"""Device identifiers are also single filename components and manifest keys."""
import re


def validate_device_id(device: str) -> str:
    if (not isinstance(device, str) or ".." in device
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", device)):
        raise ValueError("设备 ID 必须为 1–64 位字母、数字、点、下划线或短横线，以字母或数字开头且不能包含连续点")
    return device.lower()


def device_published(manifest: dict, device: str, target: str) -> bool:
    """Legacy manifests without an index still permit rendering from published rules."""
    if "device_sizes" not in manifest:
        return True
    index = manifest["device_sizes"]
    if not isinstance(index, dict):
        return False
    if target == "singbox":
        return any(f"{device}:{client}" in index for client in ("clash", "surge"))
    return f"{device}:{target}" in index
