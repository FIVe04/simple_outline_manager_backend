from fastapi import FastAPI, status, HTTPException
from fastapi.responses import JSONResponse


from outline_vpn.outline_vpn import OutlineVPN
from dotenv import load_dotenv
from contextlib import asynccontextmanager
import os


from pydantic import BaseModel


class CreateKeyRequest(BaseModel):
    name: str | None = None


def get_formatted_key_used_bytes(used_bytes: int) -> str:
    if not used_bytes:
        return ''
    units = ['Б', 'Кб', 'Мб', 'Гб', 'Тб']
    size = float(used_bytes)
    unit_idx = 0

    while size >= 1000 and unit_idx < len(units) - 1:
        size /= 1000
        unit_idx += 1

    return f"{size:.2f} {units[unit_idx]}"


def create_outline_client() -> OutlineVPN:
    api_url = os.getenv("OUTLINE_API_URL")
    cert_sha256 = os.getenv("OUTLINE_CERT_SHA_256")

    if not api_url or not cert_sha256:
        raise RuntimeError(
            "[ERROR] OUTLINE_API_URL и OUTLINE_CERT_SHA_256 are not specified in .env"
        )

    return OutlineVPN(api_url=api_url, cert_sha256=cert_sha256)


client: OutlineVPN | None = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    global client
    load_dotenv()
    client = create_outline_client()

    print("[INFO] Outline client initialized successfully")
    yield

    print("[INFO] Shutdown")


app = FastAPI(lifespan=lifespan)


@app.get("/healthcheck")
async def healthcheck():
    if not client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OutlineVPN is not initialized",
        )
    return {"status": "ok"}


@app.get("/key")
async def get_keys():
    if not client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OutlineVPN is not initialized",
        )

    keys = client.get_keys()
    return JSONResponse(content={
        "count": len(keys),
        "keys": [
            {
                "key_id": key.key_id,
                "key_name": key.name,
                "access_url": key.access_url,
                "used_bytes": get_formatted_key_used_bytes(key.used_bytes)
            } for key in keys
        ]
    })


@app.post("/key")
async def create_key(request: CreateKeyRequest):
    if not client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OutlineVPN is not initialized",
        )

    new_key = client.create_key(name=request.name)

    if new_key and new_key.access_url:
        return {
            "key_id": new_key.key_id,
            "key_name": new_key.name,
            "access_url": new_key.access_url
        }

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Key creation failed"
    )

@app.delete("/key/{key_id}")
async def delete_key(key_id: str):
    if not client:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OutlineVPN is not initialized",
        )

    resp = client.delete_key(key_id=key_id)
    if not resp:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Key deletion failed"
        )

    return {"status": "ok"}
