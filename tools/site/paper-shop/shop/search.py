from flask import Blueprint, g, render_template, request

routes = Blueprint("search", __name__)


@routes.get("/search")
def search():
    words = request.args.get("q", "")
    order = request.args.get("sort", "name")
    query = f"SELECT name, price FROM products WHERE name LIKE ? ORDER BY {order}"
    rows = g.db.execute(query, (f"%{words}%",)).fetchall()
    return render_template("search.html", rows=rows, words=words)
