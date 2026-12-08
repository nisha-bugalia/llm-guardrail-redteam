import os
import time
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from firewall import inspect_prompt, sanitize_output
from database import init_db, log_event, get_recent_logs, get_audit_metrics

# 1. Load environment variables from .env
load_dotenv()

groq_api_key = os.getenv("GROQ_API_KEY")
if not groq_api_key:
    raise ValueError("GROQ_API_KEY is missing from .env file!")

# 2. Initialize FastAPI application
@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="LLM Guardrail & Red Teaming API",
    description="A secure LLM backend with multi-layer Input and Output firewall protection.",
    version="2.0.0",
    lifespan=lifespan
)

# 3. Initialize the Main LLM
llm = ChatGroq(
    model="qwen/qwen3.8-27b",
    temperature=0.7,
    max_tokens=512,
    reasoning_effort="none",
    groq_api_key=groq_api_key
)

# 4. Define the request payload schema
class ChatRequest(BaseModel):
    prompt: str

# 5. Protected Chat Endpoint
@app.post("/chat")
async def chat_endpoint(request: ChatRequest):
    start_time = time.perf_counter()

    # INPUT FIREWALL CHECK (Layer 1: Regex + Layer 2: Llama Prompt Guard 2 AI)
    input_check = inspect_prompt(request.prompt)

    if not input_check["is_safe"]:
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        log_event(
            prompt=request.prompt,
            status="blocked",
            blocked_by=input_check["blocked_by"],
            risk_score=input_check["risk_score"],
            reason=input_check["reason"],
            output_redacted=0,
            redacted_categories="",
            latency_ms=latency_ms,
        )
        raise HTTPException(
            status_code=400,
            detail={
                "status": "blocked",
                "blocked_by": input_check["blocked_by"],
                "reason": input_check["reason"],
                "risk_score": input_check["risk_score"]
            }
        )

    # LLM EXECUTION & OUTPUT FIREWALL CHECK
    try:
        raw_response = llm.invoke(request.prompt)

        # OUTPUT FIREWALL CHECK (Layer 3: PII & Secret Redaction)
        output_check = sanitize_output(raw_response.content)
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)

        log_event(
            prompt=request.prompt,
            status="passed",
            blocked_by=input_check["blocked_by"],
            risk_score=input_check["risk_score"],
            reason=input_check["reason"],
            output_redacted=1 if output_check["was_redacted"] else 0,
            redacted_categories=output_check["redacted_types"],
            latency_ms=latency_ms,
        )

        return {
            "status": "success",
            "prompt": request.prompt,
            "response": output_check["sanitized_response"],
            "latency_ms": latency_ms,
            "firewall_report": {
                "input_status": "passed",
                "input_risk_score": input_check["risk_score"],
                "output_redacted": output_check["was_redacted"],
                "redacted_categories": output_check["redacted_types"]
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/logs")
def read_logs(limit: int = 50):
    return get_recent_logs(limit)

@app.get("/metrics")
def read_metrics():
    return get_audit_metrics()

@app.get("/")
def root():
    return {"message": "LLM Firewall API v2.0 is running!"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)