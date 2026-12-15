"""Launch the FlagLens FastAPI backend server.

From the flaglens folder:

    python backend/run_server.py
"""

from pathlib import Path

import uvicorn


def main():
    backend_dir = str(Path(__file__).resolve().parent)
    uvicorn.run(
        "app.api.main:app",
        host="127.0.0.1",
        port=8000,
        reload=False,
        app_dir=backend_dir,
    )


if __name__ == "__main__":
    main()
