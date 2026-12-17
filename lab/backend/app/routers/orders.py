from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Order, Product, User
from app.schemas import OrderIn, OrderOut
from app.security import current_user

router = APIRouter(prefix="/api/orders", tags=["orders"])


@router.get("", response_model=list[OrderOut])
def list_orders(
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
) -> list[Order]:
    query = (
        select(Order)
        .where(Order.user_id == user.id)
        .order_by(Order.created_at.desc())
        .limit(50)
    )
    return list(session.scalars(query))


@router.post("", response_model=OrderOut, status_code=status.HTTP_201_CREATED)
def create_order(
    body: OrderIn,
    session: Session = Depends(get_session),
    user: User = Depends(current_user),
) -> Order:
    product = session.scalar(
        select(Product).where(Product.id == body.product_id).with_for_update()
    )
    if product is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "product not found")
    if product.stock < body.quantity:
        raise HTTPException(status.HTTP_409_CONFLICT, "insufficient stock")

    product.stock -= body.quantity
    order = Order(
        user_id=user.id,
        product_id=product.id,
        quantity=body.quantity,
        total=product.price * body.quantity,
    )
    session.add(order)
    session.commit()
    return order
