import os

from flask import Blueprint, request, send_file

from shop.access import customer_only

FOLDER = "/srv/shop/invoices"

routes = Blueprint("invoices", __name__)


@routes.get("/invoice")
@customer_only
def download():
    name = request.args["file"]
    path = os.path.join(FOLDER, name)
    return send_file(path)
