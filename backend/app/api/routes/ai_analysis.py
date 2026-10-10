from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.db import get_db
from app.models.user import User, UserRole
from app.schemas.ai_analysis import AIAnalysisResponse
from app.services.ai.analysis import AIAlertNotFound, AIAnalysisService
from app.services.ai.provider import AIInvalidResponse, AIProviderTimeout, AIProviderUnavailable

router = APIRouter(prefix="/ai", tags=["AI Threat Analysis"])
analyst_or_admin = require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)


@router.post("/analyze/{alert_id}", response_model=AIAnalysisResponse)
def analyze_alert(
    alert_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
) -> AIAnalysisResponse:
    try:
        return AIAnalysisService(db).analyze(alert_id, user)
    except AIAlertNotFound as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc
    except AIProviderUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AIProviderTimeout as exc:
        raise HTTPException(status_code=504, detail="AI analysis provider timed out") from exc
    except AIInvalidResponse as exc:
        raise HTTPException(
            status_code=502, detail="AI provider returned invalid analysis"
        ) from exc
