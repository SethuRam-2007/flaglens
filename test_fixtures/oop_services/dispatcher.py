"""Unsupported OOP constructs: dynamic getattr dispatch and inheritance/super()."""


class BaseHook:
    def on_event(self, event_name: str) -> str:
        return f"base:{event_name}"


class AuditHook(BaseHook):
    def on_event(self, event_name: str) -> str:
        parent = super().on_event(event_name)
        return f"audit:{parent}"


class DynamicRouter:
    def handle_default(self, payload: dict) -> str:
        return "routed"

    def route(self, mode: str, payload: dict) -> str:
        handler = getattr(self, f"handle_{mode}")
        return handler(payload)
