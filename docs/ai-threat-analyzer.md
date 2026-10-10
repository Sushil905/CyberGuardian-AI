# AI Threat Analyzer

The analyzer adds an on-demand, read-only AI assessment for an existing alert. It reads the alert and at most 25 linked log records from the configured database, returns a validated assessment, and stores the result and provider/model metadata in `ai_analysis_history`. It does not change the alert, its severity, or its workflow status.

## Ollama setup

Install Ollama using the instructions for your operating system at [ollama.com](https://ollama.com/). Start the Ollama service, then choose and download a model that supports structured JSON output. The backend does not select or download a model for you. For example, use `ollama pull <model-name>` and set `OLLAMA_MODEL` to that exact installed identifier (including a tag, if applicable).

For CLI installations, start the local API with `ollama serve` (desktop installations may start it automatically). Confirm the selected model is installed with `ollama list`.

Configure these values in `backend/.env`:

| Variable | Purpose | Default |
| --- | --- | --- |
| `AI_PROVIDER` | Provider implementation; currently `ollama` | `ollama` |
| `OLLAMA_BASE_URL` | Ollama HTTP API base URL | `http://127.0.0.1:11434` |
| `OLLAMA_MODEL` | Exact locally installed model identifier | empty; analysis returns 503 until set |
| `AI_REQUEST_TIMEOUT_SECONDS` | Request timeout, from 1 to 120 seconds | `30` |
| `AI_OUTPUT_TOKENS` | Bounded generation budget, from 128 to 2048 tokens | `1024` |

If the API runs in Docker while Ollama runs on the host, configure a base URL reachable from the container (for example, the host gateway address for that platform). Do not assume `127.0.0.1` inside a container points to the host.

Apply the migration and start the API from `backend/`:

```bash
alembic upgrade head
uvicorn app.main:app --reload
```

Unit tests use mocked provider responses and do not require Ollama. A real model is only needed to exercise the live integration manually.

## API

`POST /api/v1/ai/analyze/{alert_id}` requires a Bearer access token belonging to an Admin or Security Analyst. It has no request body. Missing alerts return 404; an unavailable Ollama service/model returns 503; provider timeout returns 504; malformed or unsupported provider output returns 502.

```bash
curl -X POST 'http://localhost:8000/api/v1/ai/analyze/<alert-id>' \
  -H 'Authorization: Bearer <access-token>'
```

Success responses use the backend's standard `{ "success": true, "message": "...", "data": ... }` envelope. The `data` object has this shape:

```json
{
  "alert_id": "<alert-id>",
  "risk_score": 72,
  "severity_assessment": "high",
  "summary": "Several failed authentication events precede a successful login.",
  "explanation": "The linked events indicate a possible credential attack; the data does not establish who operated the source.",
  "observed_facts": [
    {
      "statement": "The linked event type is login_failed.",
      "evidence_ids": ["log:<log-id>:event_type"]
    }
  ],
  "hypotheses": ["The activity may represent password guessing."],
  "supporting_evidence": [
    {
      "evidence_id": "log:<log-id>:event_type",
      "record_type": "log",
      "record_id": "<log-id>",
      "field": "event_type",
      "observed_value": "login_failed"
    }
  ],
  "recommended_investigation_steps": ["Review authentication activity for this account in the surrounding time window."],
  "confidence": "medium",
  "limitations": ["Only logs linked to this alert were reviewed."],
  "provider": "ollama",
  "model_id": "<configured-model>",
  "created_at": "2026-10-10T12:00:00Z"
}
```

## Safeguards and limitations

- Only Admins and Security Analysts can call the endpoint. The current alert model has no per-user ownership boundary, so authorization follows the existing shared analyst/admin alert access model.
- At most 25 linked logs are queried, with a 64 KiB total evidence-prompt cap. Only selected normalized columns are loaded; arbitrary `raw_event` and metadata blobs are excluded. Text fields are truncated. The API response contains cited observed values, while persisted analysis history omits those values and stores only references/field names with the structured assessment.
- Log values and alert text are treated as untrusted evidence. The prompt rejects embedded instructions, and each returned evidence reference is checked against the service-built catalog. Observed facts must cite real supplied references. Hypotheses and human investigation suggestions are separate fields.
- Model output is schema-validated and bounded. Recommendations are never executed. The analyzer does not change alert severity or status.
- The provider asks Ollama to disable thinking and uses JSON-schema output. Some model variants do not support `think: false`; on those models, the token cap and structured-output validation still apply, and responses stopped for length are rejected without persistence.
- A local model can still produce an inaccurate interpretation. The score, severity assessment, confidence, hypotheses, and recommendations are advisory and require analyst review. The model has no command or network tools.
