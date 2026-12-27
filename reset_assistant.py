"""Restore recorded CC Assistant changes without resetting user-owned configuration."""

import sqlite3
import subprocess

import desktop_guard
import desktop_port
import diagnostics
import domestic_direct
import environment_settings
import ipv6_settings
import oneclick
import tunnel_guard
import windows_update


ERRORS = (OSError, ValueError, RuntimeError, KeyError, IndexError, TypeError, sqlite3.Error, subprocess.SubprocessError)


def verify_restored():
    def check_desktop():
        state = desktop_guard.status()
        return state["ready"] and not state["active"] and not state["rule_count"] and not state.get("errors")

    def check_route():
        root, config = diagnostics.active_runtime()
        return (not diagnostics.active_rule_set(root)
                and not (root / "agentroute/desktop-port-backup.json").exists()
                and not diagnostics.binding_fixed_tag(config))

    checks = (("全机防护", lambda: tunnel_guard.policy_record()["mode"] == "off"),
              ("桌面防护", check_desktop),
              ("国内直连", lambda: domestic_direct.read_state() is None),
              ("活动规则及入口", check_route),
              ("IPv6 备份", lambda: not ipv6_settings.backup_path().exists()),
              ("地区备份", lambda: not environment_settings.backup_path().exists()),
              ("Windows 自动更新", lambda: not windows_update.recorded()))
    steps = []
    for label, verify in checks:
        try:
            ok = bool(verify())
            detail = "已核验" if ok else "仍有配置或状态未确认，请复核。"
        except ERRORS:
            ok, detail = False, "当前无法读回，请复核。"
        steps.append({"label": "复查 · " + label, "ok": ok, "detail": detail})
    return steps


def run():
    steps = []

    def attempt(label, action):
        try:
            detail = action()
        except ERRORS as error:
            detail = ("Windows 操作超时，可重试。" if isinstance(error, subprocess.TimeoutExpired)
                      else (str(error).splitlines() or ["操作未完成。"])[0][:260])
            steps.append({"label": label, "ok": False, "detail": detail})
        else:
            steps.append({"label": label, "ok": True, "detail": detail})

    domestic_warning = ""
    policy = None

    def restore_global():
        nonlocal domestic_warning, policy
        policy = tunnel_guard.change("tun-restore")
        domestic_warning = policy.get("domesticRestoreWarning", "")
        return "已确认助手的全机防护规则已移除。"

    attempt("全机防护", restore_global)
    if domestic_warning:
        steps.append({"label": "国内直连", "ok": False, "detail": domestic_warning[:260]})
    attempt("桌面应用防火墙", desktop_guard.restore)

    def client():
        exe, pid = oneclick.current_app()
        data = exe.parent / "agentroute"
        if (data / "desktop-port-backup.json").is_file() or (data / "restore-route.txt").is_file():
            oneclick.require_profile_schema(exe.parent)
        if (data / "desktop-port-backup.json").is_file():
            attempt("专用代理入口", lambda: desktop_port.change(exe, pid, restore=True))
        if (data / "restore-route.txt").is_file():
            if domestic_warning or domestic_direct.read_state() is not None:
                raise RuntimeError("请先完成国内直连的恢复，再回滚原路由。")
            message = oneclick.apply("restore")
            if message:
                raise RuntimeError(message)
            return "已核验当前路由已退出 AgentRoute。"
        if diagnostics.active_rule_set(exe.parent):
            raise ValueError("AgentRoute 正在使用，但未找到原路由备份。请在 v2rayN 中选择原路由。")
        return "当前路由没有待恢复的备份。"

    attempt("v2rayN 路由", client)
    attempt("Windows 自动更新", lambda: windows_update.change(False) if windows_update.recorded() else "无需恢复。")
    for label, settings in (("物理网卡 IPv6", ipv6_settings), ("Windows 地区、语言和时区", environment_settings)):
        attempt(label, lambda settings=settings: settings.restore() if settings.backup_path().is_file() else "无需恢复。")
    steps.extend(verify_restored())
    return {"complete": all(step["ok"] for step in steps), "steps": steps, "policy": policy}
