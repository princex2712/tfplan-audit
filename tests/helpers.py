from __future__ import annotations


def make_change(
    address: str,
    resource_type: str,
    actions: list[str],
    *,
    after: object = None,
    before: object = None,
    mode: str = "managed",
) -> dict[str, object]:
    return {
        "address": address,
        "mode": mode,
        "type": resource_type,
        "change": {"actions": actions, "before": before, "after": after},
    }
