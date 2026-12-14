from fastapi import FastAPI
from routers.items import router as items_router

app = FastAPI(title="Inventory Service")
app.include_router(items_router, prefix="/v1")


@app.get("/health")
async def health_check():
    return {"ok": True}
