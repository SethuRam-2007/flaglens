"""Separate adapter classes sharing identical method names and attribute names."""

from flags import is_enabled


class PrimaryAdapter:
    endpoint_path = "/v1/primary"

    def __init__(self) -> None:
        self.token: str | None = None

    @classmethod
    def endpoint(cls) -> str:
        return f"{cls.endpoint_path}/v2"

    def execute(self, payload: dict) -> str:
        if is_enabled("PRIMARY_GATEWAY_V2"):
            self.token = f"pri:{cls_endpoint(self.endpoint())}"
        return self.token or "default_primary"


def cls_endpoint(value: str) -> str:
    return value.strip()


class BackupAdapter:
    def __init__(self) -> None:
        self.token: str | None = None

    @staticmethod
    def normalize(raw: str) -> str:
        return raw.strip().lower()

    def execute(self, payload: dict) -> str:
        if is_enabled("BACKUP_GATEWAY_V2"):
            self.token = self.normalize("sec_token")
        return self.token or "default_backup"
