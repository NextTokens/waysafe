from functools import wraps

from flask import abort, g, redirect

from shop.db import one


def customer_only(view):
    @wraps(view)
    def checked(*args, **kwargs):
        if g.customer is None:
            return redirect("/login")
        return view(*args, **kwargs)

    return checked


def admin_only(view):
    @wraps(view)
    def checked(*args, **kwargs):
        customer = g.customer and one(g.db, "SELECT admin FROM customers WHERE id = ?", g.customer)
        if not customer or not customer["admin"]:
            abort(403)
        return view(*args, **kwargs)

    return checked
