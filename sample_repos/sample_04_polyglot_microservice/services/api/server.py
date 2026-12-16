import yaml
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="Billing Polyglot Microservice")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.post("/webhook/yaml")
def parse_config(raw_yaml: str):
    return yaml.load(raw_yaml, Loader=yaml.FullLoader)


@app.get("/upstream")
def call_upstream():
    return requests.get("https://internal.billing.local/status", verify=False, timeout=5).json()
