"""HTTP endpoints for the AI layer (Fase 3)."""
from __future__ import annotations

from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

try:
    from typing import Literal
except ImportError:  # pragma: no cover
    from typing_extensions import Literal

from ..models import AnalysisResult
from ..auth import Principal, require_api_token_no_rate_limit
from ..guards import llm_budget
from .service import (
    AIServiceError, AIUnavailableError, charge_principal, config_intent, diagnose, translate_query,
)

def _charge_llm_budget(
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> None:
    """Refuse the call once a daily cap is spent (LLM_MAX_EUR_PER_DAY*, LLM_MAX_CALLS_PER_DAY*)."""
    llm_budget.consume(principal.tenant_id)


router = APIRouter(dependencies=[Depends(_charge_llm_budget)])

Lang = Literal["es", "en"]


class DiagnoseRequest(BaseModel):
    analysis: AnalysisResult
    lang: Lang = "es"


class DiagnoseResponse(BaseModel):
    diagnosis: str
    model: str
    usage: Dict[str, int]


class QueryRequest(BaseModel):
    question: str = Field(min_length=3, max_length=500)
    analysis: AnalysisResult
    lang: Lang = "es"


class QueryResponse(BaseModel):
    filter: str
    explanation: str
    matched_tcp_streams: List[int]
    matched_issue_ids: List[str]
    model: str


_NAME = Field(default_factory=list, max_length=300)


class ConfigNames(BaseModel):
    interfaces: List[str] = _NAME
    zones: List[str] = _NAME
    addresses: List[str] = _NAME


class ConfigIntentRequest(BaseModel):
    text: str = Field(min_length=3, max_length=1000)
    vendor: Literal["fortios", "panos"]
    names: ConfigNames = Field(default_factory=ConfigNames)


class ConfigIntentResponse(BaseModel):
    template: Optional[str]
    values: Dict[str, str]
    model: str


def _short_names(names: List[str]) -> List[str]:
    return [n[:64] for n in names if isinstance(n, str)][:300]


def _handle(principal: Principal, callable_, *args):
    token = charge_principal.set(principal.tenant_id)
    try:
        return callable_(*args)
    except AIUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except AIServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    finally:
        charge_principal.reset(token)


# The principal dependency is the one _charge_llm_budget already resolved
# (FastAPI caches it per request): it says whose euro budget pays the call.
@router.post("/diagnose", response_model=DiagnoseResponse)
def diagnose_endpoint(
    request: DiagnoseRequest,
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> DiagnoseResponse:
    return DiagnoseResponse(**_handle(principal, diagnose, request.analysis, request.lang))


@router.post("/query", response_model=QueryResponse)
def query_endpoint(
    request: QueryRequest,
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> QueryResponse:
    return QueryResponse(
        **_handle(principal, translate_query, request.question, request.analysis, request.lang)
    )


@router.post("/ai/config-intent", response_model=ConfigIntentResponse)
def config_intent_endpoint(
    request: ConfigIntentRequest,
    principal: Principal = Depends(require_api_token_no_rate_limit),
) -> ConfigIntentResponse:
    names = {
        "interfaces": _short_names(request.names.interfaces),
        "zones": _short_names(request.names.zones),
        "addresses": _short_names(request.names.addresses),
    }
    return ConfigIntentResponse(**_handle(principal, config_intent, request.text, request.vendor, names))
