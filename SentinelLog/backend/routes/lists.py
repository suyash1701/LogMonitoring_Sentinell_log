"""
routes/lists.py
----------------
Blacklist and whitelist management.

- GET/POST/DELETE /api/lists/blacklist
- GET/POST/DELETE /api/lists/whitelist

Blacklisted IPs are always treated as malicious (severity boosted, flagged
in attacker profiles) regardless of behavior. Whitelisted IPs are excluded
from alerting/classification even if their raw behavior looks suspicious
(e.g. a known internal vulnerability scanner).
"""

import ipaddress

from flask import Blueprint, request, jsonify

from services.database import execute, query_all

lists_bp = Blueprint("lists", __name__)


def _list_endpoints(table_name):
    def get_all():
        return jsonify(query_all(f"SELECT * FROM {table_name} ORDER BY added_at DESC"))

    def add():
        data = request.get_json(force=True, silent=True) or {}
        ip = (data.get("ip") or "").strip()
        reason = (data.get("reason") or "").strip()
        if not ip:
            return jsonify({"error": "ip is required"}), 400
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return jsonify({"error": "not a valid IP address"}), 400
        execute(f"INSERT OR REPLACE INTO {table_name} (ip, reason) VALUES (?, ?)", (ip, reason), commit=True)
        return jsonify({"ip": ip, "reason": reason}), 201

    def remove(ip):
        execute(f"DELETE FROM {table_name} WHERE ip=?", (ip,), commit=True)
        return jsonify({"deleted": ip})

    return get_all, add, remove


_bl_get, _bl_add, _bl_remove = _list_endpoints("blacklist")
_wl_get, _wl_add, _wl_remove = _list_endpoints("whitelist")

lists_bp.add_url_rule("/blacklist", "blacklist_get", _bl_get, methods=["GET"])
lists_bp.add_url_rule("/blacklist", "blacklist_add", _bl_add, methods=["POST"])
lists_bp.add_url_rule("/blacklist/<ip>", "blacklist_remove", _bl_remove, methods=["DELETE"])

lists_bp.add_url_rule("/whitelist", "whitelist_get", _wl_get, methods=["GET"])
lists_bp.add_url_rule("/whitelist", "whitelist_add", _wl_add, methods=["POST"])
lists_bp.add_url_rule("/whitelist/<ip>", "whitelist_remove", _wl_remove, methods=["DELETE"])
