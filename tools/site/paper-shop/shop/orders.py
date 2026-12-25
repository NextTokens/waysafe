from flask import Blueprint, abort, g, render_template

from shop.access import customer_only
from shop.db import one

routes = Blueprint("orders", __name__)


@routes.get("/orders/<int:number>")
@customer_only
def show(number):
    order = one(g.db, "SELECT * FROM orders WHERE id = ?", number)
    if order is None or order["customer"] != g.customer:
        abort(404)
    return render_template("order.html", order=order)


@routes.get("/orders/<int:number>/print")
@customer_only
def printed(number):
    order = one(g.db, "SELECT * FROM orders WHERE id = ?", number)
    if order is None:
        abort(404)
    return render_template("print.html", order=order)
