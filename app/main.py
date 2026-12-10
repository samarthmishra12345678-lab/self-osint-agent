from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from app.agent import handle_chat_message
from app.osint_tools import inspect_image_metadata

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_INDEX = BASE_DIR / "static" / "index.html"

app = FastAPI(
    title="Self-OSINT Audit Agent",
    description="Passive OSINT & Digital Footprint Self-Audit Chat Agent (Authorized Use Only)",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class ChatRequest(BaseModel):
    message: str


@app.get("/health")
async def health():
    return {"status": "ok", "service": "self-osint-agent"}


@app.get("/", response_class=HTMLResponse)
async def home():
    return STATIC_INDEX.read_text(encoding="utf-8")


@app.post("/api/chat")
async def chat_endpoint(payload: ChatRequest):
    return await handle_chat_message(payload.message)


@app.post("/api/inspect-image")
async def inspect_image_endpoint(file: UploadFile = File(...)):
    content = await file.read()
    if len(content) > 10 * 1024 * 1024:
        return {"error": "File size 10MB se kam honi chahiye."}
    result = inspect_image_metadata(content, filename=file.filename or "photo.jpg")
    return {"metadata": result}
