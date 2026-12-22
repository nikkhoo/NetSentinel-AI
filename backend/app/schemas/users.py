"""User read model. It has **no** password-hash field, by design (BC-T4, DECISIONS.md D-030)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import AliasPath, BaseModel, ConfigDict, Field


class UserRead(BaseModel):
    """What the API may reveal about a user. Built from the ORM row with ``model_validate``."""

    model_config = ConfigDict(from_attributes=True, extra="forbid", frozen=True)

    id: uuid.UUID
    username: str
    email: str
    role: str = Field(validation_alias=AliasPath("role", "name"))
    is_active: bool
    must_change_password: bool
    locked_until: datetime | None
    last_login_at: datetime | None
    created_at: datetime
    updated_at: datetime
