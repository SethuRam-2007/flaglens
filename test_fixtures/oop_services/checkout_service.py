"""Object-oriented checkout service with flag-dependent initialization and independent flags."""

from flags import is_enabled


class CheckoutService:
    def __init__(self) -> None:
        self.session_token: str | None = None
        self.deferred_order: str | None = None
        self.receipt_format: str = "standard"

    def setup_session(self, order_id: str) -> None:
        if is_enabled("DEFER_TOKEN_INIT"):
            self.deferred_order = order_id
        else:
            self.session_token = f"tok_{order_id}"

    def confirm_payment(self, order_id: str) -> str:
        if is_enabled("STRICT_SESSION_CHECK"):
            if not self.session_token:
                raise RuntimeError("Session token missing")
        return self.session_token or f"guest_{order_id}"

    def build_receipt(self, order_id: str) -> str:
        if is_enabled("COMPACT_RECEIPT"):
            self.receipt_format = "compact"
        return f"{self.receipt_format}:{order_id}"

    def process(self, order_id: str) -> dict[str, str]:
        self.setup_session(order_id)
        token = self.confirm_payment(order_id)
        receipt = self.build_receipt(order_id)
        return {"token": token, "receipt": receipt}
