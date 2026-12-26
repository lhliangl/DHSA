"""Oracle registries used by the evaluation suites.

``PARADIGM_ORACLES`` maps the four compared paradigms (the three baselines and
DHSA).  ``INTERNAL_ABLATION_ORACLES`` is DHSA's incremental evidence ablation
and ``ORACLES`` keeps the numeric variant names O1..O5.
"""

from .baselines.feedback import feedback
from .baselines.resp_sim import resp_sim
from .baselines.sql_text import sql_text
from .oracle import O2, O4, O5

ORACLES = {"O1": resp_sim, "O2": O2, "O3": sql_text, "O4": O4, "O5": O5}
PARADIGM_ORACLES = {
    "RespSim": resp_sim,
    "Feedback": feedback,
    "SQL-Text": sql_text,
    "DHSA": O5,
}
INTERNAL_ABLATION_ORACLES = {
    "SQL-Text (Orig DHSA)": sql_text,
    "+DB Outcome": O4,
    "Full DHSA": O5,
}
