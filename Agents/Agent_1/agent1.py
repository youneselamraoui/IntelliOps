import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

load_dotenv()

from api.routes import router
from service import scheduler


@asynccontextmanager
async def lifespan(app):
    stop = threading.Event()
    scheduler.start(stop)
    yield
    stop.set()


app = FastAPI(title="IntelliOps - Agent 1", lifespan=lifespan)
app.include_router(router)
app.mount("/ui", StaticFiles(directory=Path(__file__).parent / "static", html=True))


@app.get("/")
def root():
    return RedirectResponse("/ui/")


if __name__ == "__main__":
    uvicorn.run(app, host=os.getenv("AGENT_HOST", "127.0.0.1"), port=8000)
