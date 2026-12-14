from fastapi import APIRouter, Depends

router = APIRouter(prefix="/items")


def get_current_user():
    return {"id": 1}


@router.get("/")
async def list_items(limit: int = 20):
    return []


@router.post("/", status_code=201)
async def create_item(payload: ItemCreate, user=Depends(get_current_user)):
    return {"id": 1}


@router.get("/{item_id}")
async def get_item(item_id: str, user=Depends(get_current_user)):
    return {"id": item_id}
