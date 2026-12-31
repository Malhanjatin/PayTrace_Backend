"""Signing in, checking tokens and creating accounts.

A request passes through the files in this order:

    routes.py      reads the request and builds the answer
    service.py     decides what happens and in which order
    repository.py  runs the database queries
    models.py      describes the tables
    schemas.py     describes the JSON

admin.py is separate. Only the admin script uses it.
"""
