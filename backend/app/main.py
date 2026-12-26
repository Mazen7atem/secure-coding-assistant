"""Application entry point: `uvicorn app.main:app --reload`."""

import mimetypes

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.routes import router
from app.paths import FRONTEND_DIR

# On some Windows machines the registry maps .js to text/plain, and browsers then
# refuse to run JavaScript modules.
mimetypes.add_type("text/javascript", ".js")

app = FastAPI(title="Secure Coding Assistant", version="0.1.0")
app.include_router(router)

# Mounted last: "/" matches every path that no API route has taken.
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
