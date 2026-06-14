# distributed_pq_signatures

A small Python 3.13 project for Project 2: a 2-party distributed
post-quantum signature scheme based on ML-DSA and DOTT21.

The current code implements the key-generation part in
DOTT21 Figure 6 / `DS2.Gen`. This is the key-generation routine reused by
the assignment's DS3 signing protocol. There is no networking yet: both
participants run as local threads, and the commitment/opening checks are
represented as local transcript checks.

## Setup

From this folder, create and activate a Python 3.13 virtual environment:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install the required package:

```powershell
python -m pip install -r requirements.txt
```

## Run

Run key generation and party thread startup:

```powershell
python main.py
```

The script prints the generated public-key shapes, the derived norm bounds,
short prefixes of the local transcript commitments `H1(A_j, j)` and
`H2(t_j, j)`, and the initial knowledge held by each party thread.

## Files

- `distributed_pq_signatures/parameters.py`: assignment parameters loaded as
  a `ProjectParameters` class.
- `distributed_pq_signatures/polynomialrings.py`: basic arithmetic in
  `R_q = Z_q[X] / (X^N + 1)`.
- `distributed_pq_signatures/random_oracles.py`: SHAKE-256 helpers used as
  random-oracle-style commitments.
- `distributed_pq_signatures/keygen.py`: `DS2.Gen` matrix generation
  and key-pair generation.
- `distributed_pq_signatures/party.py`: local party threads, per-party inboxes,
  broadcast messaging, and round synchronization.
- `distributed_pq_signatures/signing.py`: DS3 signing entry point.
