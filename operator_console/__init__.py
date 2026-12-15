"""The operator console's backend (D69-UI-1, plan item 224): simulation mode only.

A FastAPI app bound to the loopback address with one random token per start (``app.py``,
``__main__.py``), a scripted simulation that calls no model and opens no socket
(``simulation.py``), the simulation engagement it runs against (``engagements.py``) and the child
process that enrols it, runs ``scripts/run_harness.py`` and always withdraws it (``runner.py``).

Every operation calls an existing function or script and adds no decision logic of its own. No
request carries free text to a model: there is no model. ``control_plane/web/`` (D29) is not
changed and not mounted.
"""
