"""
model.py — Pydantic request/response models (input validation).
"""
import re
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator


class Password(BaseModel):
    """Original model from the first version (kept for compatibility)."""
    usn: str
    psw: str
    url: str


# ----------------------------------------------------------------- auth
class SetupRequest(BaseModel):
    username: str = Field(min_length=3, max_length=50, examples=["aarav"])
    master_password: str = Field(min_length=10, max_length=256)

    @field_validator("username")
    @classmethod
    def _username(cls, v):
        v = v.strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,50}", v):
            raise ValueError("Username may contain letters, digits, '.', '_' and '-' (3-50 chars)")
        return v


class UnlockRequest(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    master_password: str = Field(min_length=1, max_length=256)


class ChangeMasterRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=10, max_length=256)


class SettingsUpdate(BaseModel):
    """All optional; only the fields sent are changed."""
    auto_lock_minutes: Optional[int] = Field(default=None, ge=0, le=240, description="0 = never")
    stale_days: Optional[int] = Field(default=None, ge=30, le=730)
    default_length: Optional[int] = Field(default=None, ge=8, le=64)
    theme: Optional[Literal["emerald", "oled"]] = None


# ----------------------------------------------------------- credentials
def clean_website_name(v: str) -> str:
    v = v.strip()
    if not v:
        raise ValueError("Website name is required")
    return v


TAG_RE = re.compile(r"[a-z0-9][a-z0-9 _-]{0,29}")


def clean_tags(v):
    """Lower-case, trim, de-duplicate; max 10 tags of 1-30 characters."""
    if v is None:
        return None
    out = []
    for t in v:
        t = " ".join(str(t).strip().lower().split())
        if not t:
            continue
        if not TAG_RE.fullmatch(t):
            raise ValueError(f"Tag '{t}': use letters, digits, space, '-' or '_' (max 30 characters)")
        if t not in out:
            out.append(t)
    if len(out) > 10:
        raise ValueError("At most 10 tags per password")
    return out


def clean_url(v: Optional[str]) -> Optional[str]:
    if v is None:
        return None
    v = v.strip()
    if not v:
        return ""          # empty string = "remove the URL"
    if not re.match(r"^[a-z][a-z0-9+.-]*://", v, re.I):
        v = "https://" + v
    if not re.fullmatch(r"https?://[^\s/$.?#][^\s]*", v, re.I):
        raise ValueError("Enter a valid http(s) URL, e.g. https://example.com")
    return v


class CredentialIn(BaseModel):
    website_name: str = Field(min_length=1, max_length=100)
    website_url: Optional[str] = Field(default=None, max_length=2048)
    username: Optional[str] = Field(default=None, max_length=320, description="Optional; empty = no username")
    password: str = Field(min_length=1, max_length=512)
    category_id: int = Field(gt=0)
    notes: Optional[str] = Field(default="", max_length=5000)
    is_favorite: bool = False
    tags: list[str] = Field(default_factory=list, examples=[["2fa", "personal"]])
    allow_duplicate: bool = Field(default=False, description="Save even if the same website + username exists")

    @field_validator("tags")
    @classmethod
    def _tags(cls, v):
        return clean_tags(v)

    @field_validator("website_name")
    @classmethod
    def _name(cls, v):
        return clean_website_name(v)

    @field_validator("website_url")
    @classmethod
    def _url(cls, v):
        return clean_url(v)


class CredentialUpdate(BaseModel):
    """All fields optional — only supplied fields are changed (PATCH)."""
    website_name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    website_url: Optional[str] = Field(default=None, max_length=2048)
    username: Optional[str] = Field(default=None, max_length=320, description='"" removes the username')
    password: Optional[str] = Field(default=None, min_length=1, max_length=512)
    category_id: Optional[int] = Field(default=None, gt=0)
    notes: Optional[str] = Field(default=None, max_length=5000)
    is_favorite: Optional[bool] = None
    tags: Optional[list[str]] = None

    @field_validator("tags")
    @classmethod
    def _tags(cls, v):
        return clean_tags(v)

    @field_validator("website_name")
    @classmethod
    def _name(cls, v):
        return None if v is None else clean_website_name(v)

    @field_validator("website_url")
    @classmethod
    def _url(cls, v):
        return clean_url(v)


class FavoriteUpdate(BaseModel):
    is_favorite: bool


class CredentialOut(BaseModel):
    credential_id: int
    website_name: str
    website_url: Optional[str]
    username: str
    password: Optional[str] = None
    notes: Optional[str] = None
    category_id: int
    category_name: str
    is_favorite: bool
    created_at: datetime
    updated_at: datetime
    password_length: int
    strength_score: int
    strength_label: str
    is_reused: bool = False
    tags: list[str] = []
    last_password_change: Optional[datetime] = None
    days_since_change: Optional[int] = None


# ------------------------------------------------------------- generator
class GenerateRequest(BaseModel):
    length: int = Field(default=20, ge=8, le=64)
    count: int = Field(default=1, ge=1, le=20, description="How many passwords to generate")
    uppercase: bool = True
    lowercase: bool = True
    digits: bool = True
    symbols: bool = True
    exclude_ambiguous: bool = False


class StrengthRequest(BaseModel):
    password: str = Field(min_length=1, max_length=512)


class CopyEvent(BaseModel):
    field: Literal["username", "password"]


class NoteIn(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    category_id: int = Field(gt=0)
    content: str = Field(min_length=1, max_length=20000)

    @field_validator("title")
    @classmethod
    def _title(cls, v):
        v = v.strip()
        if not v:
            raise ValueError("Title is required")
        return v


class NoteUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=120)
    category_id: Optional[int] = Field(default=None, gt=0)
    content: Optional[str] = Field(default=None, min_length=1, max_length=20000)

    @field_validator("title")
    @classmethod
    def _title(cls, v):
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError("Title is required")
        return v


class ImportRequest(BaseModel):
    csv: str = Field(min_length=1, max_length=2_000_000)
    confirm: bool = False


class ExportRequest(BaseModel):
    passphrase: str = Field(min_length=10, max_length=256)
    confirm: bool = False


class BackupImportRequest(BaseModel):
    backup: str = Field(min_length=10, max_length=20_000_000, description="Contents of a .whbackup file")
    passphrase: str = Field(min_length=1, max_length=256)
    confirm: bool = False


class SqlQuery(BaseModel):
    sql: str = Field(min_length=1, max_length=4000)
