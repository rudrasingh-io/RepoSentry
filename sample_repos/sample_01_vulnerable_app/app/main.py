import os
import sqlite3
import subprocess
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/user")
def get_user(user_id: str):
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(f"SELECT id, name FROM users WHERE id = '{user_id}'")
    return {"rows": cur.fetchall()}


def evaluate_discount(expr: str):
    return eval(expr)


def run_diagnostic(host: str):
    return subprocess.run(f"ping -c 1 {host}", shell=True, check=False)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
