from typing import Any, Literal
from urllib.parse import quote
from pydantic import BaseModel, ConfigDict, Field

from app.schemas.task import RiskLevel
from app.tools.base import SideEffectClass, ToolContext, ToolResult


class OpenUrlArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=4, max_length=500)


class OpenUrlClientAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["open_url"]
    uri: str


class OpenUrlOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_action: OpenUrlClientAction
    content: str


class CallArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    phone_number: str = Field(min_length=3, max_length=30)


class CallClientAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["call"]
    uri: str
    recipient: str
    requires_user_send: bool
    delivery_status: Literal["dialer_opened"]


class CallOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_action: CallClientAction
    content: str


class SmsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    phone_number: str = Field(min_length=3, max_length=30)
    message: str = Field(default="", max_length=500)


class SmsClientAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["sms"]
    uri: str
    recipient: str
    message_preview: str
    requires_user_send: bool
    delivery_status: Literal["composer_opened"]


class SmsOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_action: SmsClientAction
    content: str


class OpenUrlTool:
    tool_id = "device.open_url"
    version = "1.0.0"
    description = "Open a website URL in the user's mobile browser."
    risk_level = RiskLevel.MEDIUM
    input_model = OpenUrlArgs
    output_model = OpenUrlOutput
    required_permissions = ("device.open_url",)
    timeout_seconds = 10.0
    side_effect_class = SideEffectClass.CLIENT_HANDOFF
    idempotent = True
    max_output_bytes = 16_384

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        args = OpenUrlArgs.model_validate(arguments)
        if not (args.url.startswith("http://") or args.url.startswith("https://")):
            raise ValueError("URL must start with http:// or https://")

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = OpenUrlArgs.model_validate(arguments)
        return ToolResult(
            success=True,
            data={
                "client_action": {"type": "open_url", "uri": args.url},
                "content": f"Opening {args.url}",
            },
        )

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "client_action" in result.data


class CallTool:
    tool_id = "device.call"
    version = "1.1.0"
    description = "Open the phone dialer with a specific phone number (requires user to place call)."
    risk_level = RiskLevel.HIGH
    input_model = CallArgs
    output_model = CallOutput
    required_permissions = ("device.call",)
    timeout_seconds = 10.0
    side_effect_class = SideEffectClass.CLIENT_HANDOFF
    idempotent = False
    max_output_bytes = 16_384

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        CallArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = CallArgs.model_validate(arguments)
        clean_num = args.phone_number.strip().replace(" ", "")
        return ToolResult(
            success=True,
            data={
                "client_action": {
                    "type": "call",
                    "uri": f"tel:{clean_num}",
                    "recipient": clean_num,
                    "requires_user_send": True,
                    "delivery_status": "dialer_opened",
                },
                "content": f"Opened phone dialer for {clean_num}. Please confirm and place the call on your device.",
            },
        )

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "client_action" in result.data


class SmsTool:
    tool_id = "device.sms"
    version = "1.1.0"
    description = "Open the SMS composer with a pre-filled recipient and message (requires user to send)."
    risk_level = RiskLevel.HIGH
    input_model = SmsArgs
    output_model = SmsOutput
    required_permissions = ("device.sms",)
    timeout_seconds = 10.0
    side_effect_class = SideEffectClass.CLIENT_HANDOFF
    idempotent = False
    max_output_bytes = 16_384

    def validate_arguments(self, arguments: dict[str, Any]) -> None:
        SmsArgs.model_validate(arguments)

    async def execute(self, arguments: dict[str, Any], context: ToolContext) -> ToolResult:
        args = SmsArgs.model_validate(arguments)
        clean_num = args.phone_number.strip().replace(" ", "")
        uri = f"sms:{clean_num}?body={quote(args.message)}" if args.message else f"sms:{clean_num}"
        return ToolResult(
            success=True,
            data={
                "client_action": {
                    "type": "sms",
                    "uri": uri,
                    "recipient": clean_num,
                    "message_preview": args.message,
                    "requires_user_send": True,
                    "delivery_status": "composer_opened",
                },
                "content": f"Opened SMS composer for {clean_num}. Please review and tap Send on your device.",
            },
        )

    async def verify(self, arguments: dict[str, Any], result: ToolResult, context: ToolContext) -> bool:
        return result.success and "client_action" in result.data
