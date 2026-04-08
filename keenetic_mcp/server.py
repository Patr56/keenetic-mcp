"""Keenetic Router MCP Server."""

import asyncio
import hashlib
import os
import re
import time
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("keenetic")

# ─── Configuration ────────────────────────────────────────────────────────────

# None = not explicitly set (fall back to env var); True/False = explicit override
_config: dict[str, bool | None] = {"safe_mode": None}


def configure(*, safe_mode: bool | None = None) -> None:
    """Configure the MCP server programmatically.

    Explicit values set here take priority over environment variables.

    Args:
        safe_mode: If True, all write operations (reboot, interface changes) are
                   disabled. If None (default), defers to KEENETIC_SAFE_MODE env var.
    """
    _config["safe_mode"] = safe_mode


# ─── Keenetic HTTP client ─────────────────────────────────────────────────────

class KeeneticClient:
    """Async context manager that authenticates and wraps the Keenetic RCI API."""

    def __init__(self, host: str, user: str, password: str) -> None:
        self._host = host
        self._user = user
        self._password = password
        self._http: httpx.AsyncClient | None = None

    async def __aenter__(self) -> "KeeneticClient":
        self._http = httpx.AsyncClient(
            base_url=f"http://{self._host}",
            timeout=15.0,
        )
        await self._auth()
        return self

    async def __aexit__(self, *_: Any) -> None:
        if self._http is not None:
            await self._http.aclose()

    async def _auth(self) -> None:
        """Perform Keenetic challenge-response authentication."""
        assert self._http is not None
        resp = await self._http.get("/auth")
        if resp.status_code == 200:
            return  # session already valid
        # 401 — server sends realm and challenge
        realm = resp.headers.get("X-NDM-Realm", "")
        challenge = resp.headers.get("X-NDM-Challenge", "")
        md5 = hashlib.md5(
            f"{self._user}:{realm}:{self._password}".encode()
        ).hexdigest()
        sha256 = hashlib.sha256(
            f"{challenge}{md5}".encode()
        ).hexdigest()
        auth_resp = await self._http.post(
            "/auth", json={"login": self._user, "password": sha256}
        )
        auth_resp.raise_for_status()

    async def rci(self, payload: dict) -> dict:
        """Send a batched RCI command (POST /rci/) and return the response."""
        assert self._http is not None
        resp = await self._http.post("/rci/", json=payload)
        resp.raise_for_status()
        return resp.json()

    async def rci_get(self, path: str) -> Any:
        """Send a single RCI GET query (GET /rci/<path>)."""
        assert self._http is not None
        resp = await self._http.get(f"/rci/{path}")
        resp.raise_for_status()
        return resp.json()


# ─── Credential helpers ───────────────────────────────────────────────────────

def _get_client() -> KeeneticClient:
    # M1: read credentials lazily — picks up rotations, avoids globals in memory
    host = os.environ.get("KEENETIC_HOST", "")
    user = os.environ.get("KEENETIC_USER", "admin")
    password = os.environ.get("KEENETIC_PASS", "")
    if not host:
        raise RuntimeError(
            "KEENETIC_HOST environment variable is not set. "
            "Example: KEENETIC_HOST=192.168.1.1"
        )
    if not password:
        raise RuntimeError(
            "KEENETIC_PASS environment variable is not set."
        )
    return KeeneticClient(host=host, user=user, password=password)


def _assert_writable() -> None:
    """Raise PermissionError when running in safe mode.

    Priority: configure(safe_mode=...) > --safe-mode CLI flag > KEENETIC_SAFE_MODE env var.
    """
    explicit = _config["safe_mode"]
    if explicit is not None:
        safe = explicit
    else:
        safe = os.environ.get("KEENETIC_SAFE_MODE", "").lower() in ("1", "true", "yes")
    if safe:
        raise PermissionError(
            "The server is running in safe mode. Write operations are not allowed."
        )


def _sanitize_error(e: Exception) -> str:
    """Return error message with passwords and tokens redacted."""
    # M2: strip KEENETIC_PASS / password= / token= patterns
    msg = str(e)
    msg = re.sub(
        r'(?i)(password|token|pass)[=:\s]+\S+',
        r'\1=<redacted>',
        msg,
    )
    return msg


# ─── System ───────────────────────────────────────────────────────────────────

@mcp.tool()
async def get_system_info() -> dict:
    """Get router model, firmware version, uptime and system summary."""
    async with _get_client() as client:
        data = await client.rci({"show": {"version": {}, "system": {}}})
        version = data.get("show", {}).get("version", {})
        system = data.get("show", {}).get("system", {})
        return {k: v for k, v in {
            "model": version.get("model"),
            "firmware": version.get("release"),
            "arch": version.get("arch"),
            "uptime": system.get("uptime"),
            "memory_total": system.get("memory"),
            "memory_free": system.get("memory-free"),
            "cpu_load": system.get("load"),
        }.items() if v is not None}


# ─── Interfaces ───────────────────────────────────────────────────────────────

@mcp.tool()
async def get_interfaces() -> list[dict]:
    """List all network interfaces with their state, IP address and traffic stats."""
    async with _get_client() as client:
        data = await client.rci_get("show/interface")
        # response is a dict {name: iface_obj, ...}; numeric keys are switch ports — skip
        if isinstance(data, dict):
            ifaces = [v for k, v in data.items() if isinstance(v, dict)]
        elif isinstance(data, list):
            ifaces = data
        else:
            ifaces = [data]
        return [_interface_to_dict(iface) for iface in ifaces]


@mcp.tool()
async def get_interface(name: str) -> dict:
    """Get detailed info for a single interface.

    Args:
        name: Interface name, e.g. "GigabitEthernet0/0" or "Wireguard0".
    """
    async with _get_client() as client:
        data = await client.rci_get(f"show/interface/{name}")
        return _interface_to_dict(data)


# ─── Connected clients ────────────────────────────────────────────────────────

@mcp.tool()
async def get_connected_clients() -> list[dict]:
    """List devices currently connected to the router with traffic stats (rx/tx bytes)."""
    async with _get_client() as client:
        hosts = await client.rci_get("show/ip/hotspot/host")
        if not isinstance(hosts, list):
            hosts = [hosts] if hosts else []
        return [_host_to_dict(h) for h in hosts]


@mcp.tool()
async def get_speed(interval: float = 3.0) -> dict:
    """Measure current download/upload speed by sampling all client traffic counters.

    Args:
        interval: Sampling interval in seconds (1–10). Default 3.
    """
    interval = max(1.0, min(interval, 10.0))
    async with _get_client() as client:
        hosts1 = await client.rci_get("show/ip/hotspot/host")
        t1 = time.monotonic()

        await asyncio.sleep(interval)

        hosts2 = await client.rci_get("show/ip/hotspot/host")
        t2 = time.monotonic()

    dt = t2 - t1

    def _sum_bytes(hosts: list) -> tuple[int, int]:
        rx = sum((h.get("rxbytes") or 0) for h in hosts if h.get("active"))
        tx = sum((h.get("txbytes") or 0) for h in hosts if h.get("active"))
        return rx, tx

    rx1, tx1 = _sum_bytes(hosts1)
    rx2, tx2 = _sum_bytes(hosts2)

    dl_mbps = round((rx2 - rx1) / dt * 8 / 1_000_000, 2)
    ul_mbps = round((tx2 - tx1) / dt * 8 / 1_000_000, 2)

    # top active clients by current download
    by_mac2 = {h["mac"]: h for h in hosts2 if "mac" in h}
    by_mac1 = {h["mac"]: h for h in hosts1 if "mac" in h}
    top = []
    for mac, h2 in by_mac2.items():
        if not h2.get("active"):
            continue
        h1 = by_mac1.get(mac)
        if not h1:
            continue
        d_rx = ((h2.get("rxbytes") or 0) - (h1.get("rxbytes") or 0)) / dt * 8 / 1_000_000
        d_tx = ((h2.get("txbytes") or 0) - (h1.get("txbytes") or 0)) / dt * 8 / 1_000_000
        if d_rx + d_tx > 0.01:
            name = h2.get("hostname") or h2.get("name") or mac
            top.append({"name": name, "dl_mbps": round(d_rx, 2), "ul_mbps": round(d_tx, 2)})
    top.sort(key=lambda x: x["dl_mbps"] + x["ul_mbps"], reverse=True)

    return {
        "download_mbps": dl_mbps,
        "upload_mbps": ul_mbps,
        "interval_sec": round(dt, 1),
        "top_clients": top[:10],
    }


@mcp.tool()
async def get_wifi_associations() -> list[dict]:
    """List Wi-Fi client associations with signal strength (RSSI/SNR)."""
    async with _get_client() as client:
        data = await client.rci_get("show/associations")
        stations = data if isinstance(data, list) else data.get("station", [])
        if not isinstance(stations, list):
            stations = [stations] if stations else []
        return [_station_to_dict(s) for s in stations]


# ─── Routing ──────────────────────────────────────────────────────────────────

@mcp.tool()
async def get_routes() -> list[dict]:
    """Get the current IP routing table."""
    async with _get_client() as client:
        data = await client.rci_get("show/ip/route")
        routes = data if isinstance(data, list) else data.get("route", [])
        if not isinstance(routes, list):
            routes = [routes] if routes else []
        return [_route_to_dict(r) for r in routes]


# ─── WAN / internet ───────────────────────────────────────────────────────────

@mcp.tool()
async def get_wan_status() -> dict:
    """Get internet connection status for all WAN providers."""
    async with _get_client() as client:
        data = await client.rci_get("show/internet/status")
        return data if isinstance(data, dict) else {"raw": data}


# ─── Write operations ─────────────────────────────────────────────────────────

@mcp.tool()
async def set_interface_state(name: str, up: bool) -> dict:
    """Bring a network interface up or down.

    Args:
        name: Interface name, e.g. "GigabitEthernet0/1" or "Wireguard0".
        up: True to bring the interface up, False to bring it down.
    """
    _assert_writable()
    action = "up" if up else "down"
    async with _get_client() as client:
        await client.rci({"interface": {name: {action: True}}})
        return {"interface": name, "state": action}


@mcp.tool()
async def reboot() -> dict:
    """Reboot the router. The router will be unreachable for ~30–60 seconds."""
    _assert_writable()
    async with _get_client() as client:
        await client.rci({"system": {"reboot": {}}})
        return {"status": "reboot initiated"}


# ─── Response helpers ─────────────────────────────────────────────────────────

def _interface_to_dict(iface: Any) -> dict:
    if not isinstance(iface, dict):
        return {"raw": iface}
    return {k: v for k, v in {
        "id": iface.get("id"),
        "description": iface.get("description"),
        "type": iface.get("type"),
        "state": iface.get("state"),
        "link": iface.get("link"),
        "mtu": iface.get("mtu"),
        "mac": iface.get("mac"),
        "address": iface.get("address"),
        "mask": iface.get("mask"),
        "rx_bytes": iface.get("rxbytes"),
        "tx_bytes": iface.get("txbytes"),
        "rx_packets": iface.get("rxpackets"),
        "tx_packets": iface.get("txpackets"),
    }.items() if v is not None}


def _host_to_dict(host: Any) -> dict:
    if not isinstance(host, dict):
        return {"raw": host}
    return {k: v for k, v in {
        "mac": host.get("mac"),
        "ip": host.get("ip"),
        "hostname": host.get("name") or host.get("hostname"),
        "interface": host.get("interface", {}).get("name") or host.get("interface") if isinstance(host.get("interface"), dict) else host.get("interface"),
        "active": host.get("active"),
        "registered": host.get("registered"),
        "rx_bytes": host.get("rxbytes"),
        "tx_bytes": host.get("txbytes"),
        "uptime": host.get("uptime"),
    }.items() if v is not None}


def _station_to_dict(station: Any) -> dict:
    if not isinstance(station, dict):
        return {"raw": station}
    return {k: v for k, v in {
        "mac": station.get("mac"),
        "ssid": station.get("ssid"),
        "interface": station.get("ap"),
        "rssi": station.get("rssi"),
        "snr": station.get("snr"),
        "rate_tx": station.get("txrate"),
        "rate_rx": station.get("rxrate"),
        "band": station.get("band"),
    }.items() if v is not None}


def _route_to_dict(route: Any) -> dict:
    if not isinstance(route, dict):
        return {"raw": route}
    return {k: v for k, v in {
        "destination": route.get("destination"),  # CIDR e.g. "0.0.0.0/0"
        "gateway": route.get("gateway"),
        "interface": route.get("interface"),
        "metric": route.get("metric"),
        "proto": route.get("proto"),
        "flags": route.get("flags"),
    }.items() if v is not None}


# ─── Entry point ──────────────────────────────────────────────────────────────

def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="Keenetic Router MCP Server")
    parser.add_argument(
        "--safe-mode",
        action="store_true",
        default=False,
        help="Disable all write operations: reboot, interface state changes (overrides KEENETIC_SAFE_MODE env var)",
    )
    args = parser.parse_args()
    if args.safe_mode:
        configure(safe_mode=True)
    mcp.run()


if __name__ == "__main__":
    main()
