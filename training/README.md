# Training the detection model

Content inspection reads a model file, `waap.data`. It has two halves:

- **Signatures**: what to look for in a value (patterns and keywords).
- **Scores**: how much each thing found counts towards calling a value an attack.

`waf-train` keeps the signatures of a base model, but for the corrections in
`src/patch.rs`, and learns the scores from recorded traffic. The base is open-appsec's basic model
(`crates/waap/model/waap.data`, Apache 2.0). The advanced model is not used:
its licence forbids use in a WAF, and nothing here is taken from it.

## Use

    cargo build --release -p waf-train

    # measure a model
    target/release/waf-train score MODEL --legit DIR... --attacks DIR...

    # what the refused ordinary requests were refused for
    target/release/waf-train alarms MODEL --legit DIR...

    # fit a model
    target/release/waf-train fit crates/waap/model/waap.data training/models/waap.data \
        --legit training/data/wcp/legitimate \
        --attacks training/data/wcp/malicious training/data/patt

A request file is a JSON list of `{"method", "url", "headers": {..}, "data"}`.
One part in five is held out: `fit` never fits to it and `score` reports it
apart. Ordinary traffic is held out a whole site at a time; an attack together
with the other request that carries the same payload.

To use the fitted model, point `waap.model` in the proxy's config at it.

## Benchmark

    python3 training/bench/generate.py training/data/bench
    target/release/waf-train bench training/models/waap.data training/data/bench --check training/bench/baseline.tsv

Requests written by hand that nothing is fitted to (`fit` refuses the folder):
each payload of twelve kinds of attack in every place a request has, the same
payloads hidden by encodings, wrappers and formats, and ordinary requests that
look like attacks. `--check` fails when a file of attacks has fewer caught than
`baseline.tsv` records, or a file of ordinary requests more refused; `--record`
writes the file anew after a change that is meant.

At medium sensitivity, 2178 attacks, 621 evasions, 123 ordinary requests:

| Model | Attacks caught | Evasions caught | Ordinary refused |
|---|---|---|---|
| open-appsec basic | 96.6% | 99.5% | 39.0% |
| `models/waap.data` (ours) | 94.4% | 94.2% | 16.3% |

The ordinary requests here are chosen to be hard (searches for `curl vs wget`,
SQL and code in JSON fields), so the last column says where the false alarms
are and not how many a site would see. Whoever improves detection reads this
benchmark's misses, so it stops being unseen for what was written after it:
add payloads from new sources when measuring a new claim.

## Evaluation on unseen data

    python3 training/tools/split_eval.py training/data/eval/all training/data/eval
    target/release/waf-train bench training/models/waap.data training/data/eval/dev --check training/bench/eval-dev.tsv

Attacks and ordinary requests from sources nothing is fitted to (`fit` refuses
the folder), and attacks in none of the fitting data: 36,356 attacks from
gotestwaf, OWASP CRS's regression tests, payloadbox and SecLists, and 690,547
ordinary requests: URLs of 44,120 sites from Common Crawl, Wikipedia text in
twelve languages, CSIC 2010, JSON bodies from OpenAPI examples, and Stack
Exchange posts. Sources, licences and counts are written next to the data.

It is split in two, a payload or a site on one side only. `dev` is read
while improving detection; `test` is measured when a change is done, and its
misses are not read.

At medium sensitivity, before any change made from it (both halves):

| | Ordinary refused: URLs, Wikipedia, CSIC, OpenAPI | Attacks caught: gotestwaf, payloadbox, SecLists | CRS tests caught |
|---|---|---|---|
| `models/waap.data` | 0.16% | 94.1% | 32.8% |
| the same, with its trees | 0.14% | 94.4% | 32.6% |
| open-appsec basic | 0.92% | 97.3% | 47.0% |
| Coraza 3.8 + CRS 4.25, paranoia 1, content rules | 1.17% | 77.7% | 64.7% |
| the same, paranoia 2 | 5.43% | 97.1% | 83.7% |

With the threshold moved so each refuses as many ordinary requests,
`models/waap.data` and open-appsec basic catch about as many attacks: 95.2%
and 93.7% at 0.2% refused, 97.6% and 97.4% at 1%. Stack Exchange posts,
which carry SQL, shell and HTML, are refused 45% to 95% by every engine here.

## Data

Nothing under `training/data/` is in the repository.

| Set | What | Get it |
|---|---|---|
| `wcp/legitimate` | 1,040,242 ordinary requests recorded on 185 sites | `https://downloads.openappsec.io/waf-comparison-project/legitimate.zip` |
| `wcp/malicious` | 73,924 attack requests of 7 kinds | `https://downloads.openappsec.io/waf-comparison-project/malicious.zip` |
| `patt` | 26,368 attack requests of 9 kinds, built from PayloadsAllTheThings (MIT) | `tools/fetch_payloads.py` |

The first two are the data of open-appsec's WAF comparison project
(github.com/openappsec/waf-comparison-project).

## Results

Held-out part, medium sensitivity (the proxy's default), measured by `score`
with the proxy's own engine:

| Model | Attacks caught, `wcp` | Attacks caught, `patt` | Ordinary requests refused |
|---|---|---|---|
| open-appsec basic | 99.11% | 93.70% | 16.06% |
| `models/waap.data` (ours) | 99.13% | 94.58% | 0.30% |
| the same, `--monitoring=dynatrace,tealeaf` | 99.13% | 94.58% | 0.17% |

The basic model's line was measured before the engine learned to take harmless
markup, placeholders and stack traces out of a value (`crates/waap/src/plain.rs`);
with the engine as it was then, ours refused 0.38%.

What these numbers do not show:

- The engine's rules for harmless forms and monitoring products were written
  after reading this data's false alarms, the held-out sites' among them. On
  sites with other products the rate will be higher.
- The held-out attacks come from the same lists as the fitted ones, and many
  are variations of each other. Detection of attacks from another source will
  be lower.
- A kind of attack that is in no recording is caught less often. Fitted
  without any SQL injection, the model caught 70% of it; without command
  execution 91%, without XSS 77% (measured on `wcp` alone, with an earlier
  weighting).
- About 1.2% of the recorded attacks have no value the signatures find
  anything in. No score table catches those; that takes new signatures.
- The ordinary traffic is browsing and shopping on public sites. APIs, admin
  panels and sites in other languages will see other false alarms.

## How the fit works

See the top of `src/fit.rs`. In short: the engine reports every value it found
keywords in; values of ordinary requests are pushed below the score a request
is refused at, and in each attack request the value that scores highest is
pushed above it. Keywords the recordings never show keep a coefficient derived
from the base model's score. No coefficient is negative, so nothing added to
an attack can lower its score.

## Trees

`trees/` fits gradient-boosted trees (LightGBM) that score a value in place
of the score table (`waap.engine: trees`). They are fitted in Python to what
the engine itself found in each request, and run in Rust
(`crates/waap/src/trees.rs`), which must compute the features exactly as
`trees/features.py` does.

From the repository's root:

    python3 -m venv training/trees/.venv && training/trees/.venv/bin/pip install lightgbm==4.7.0 numpy scipy
    W=target/release/waf-train M=training/models/waap.data D=training/data O=training/trees/out
    mkdir -p $O
    # what the engine finds in each request
    $W dump $M $O/main.jsonl --legit $D/wcp/legitimate --attacks $D/wcp/malicious $D/patt
    $W dump $M $O/bench.jsonl --attacks $D/bench/attacks $D/bench/evasions --legit $D/bench/legit
    # ordinary requests with relative paths and commands (Rust docs, man pages)
    (cd training/trees && .venv/bin/python ordinary.py ../data/docs)
    $W dump $M $O/docs.jsonl --legit $D/docs
    # test sets nothing is fitted to: CSIC 2010 normal traffic, READMEs, SecLists
    (cd training/trees && .venv/bin/python fresh.py ../data/fresh/raw ../data/fresh/sets)
    $W dump $M $O/fresh.jsonl --legit $D/fresh/sets/csic $D/fresh/sets/readmes --attacks $D/fresh/sets/seclists
    # five fits, measured, and written as one model that averages them
    cd training/trees
    for s in 101 102 103 104 105; do .venv/bin/python train.py --docs-weight=0.1 --seed=$s; done
    .venv/bin/python evaluate.py w0.1-s101 w0.1-s102 w0.1-s103 w0.1-s104 w0.1-s105
    .venv/bin/python export.py w0.1-s101,w0.1-s102,w0.1-s103,w0.1-s104,w0.1-s105 ../models/waap-trees.json 0.05
    # every held-out attack wrapped in prose: the trees must hold as the table does
    .venv/bin/python pad.py ../data/padded
    cd ../..
    # the Rust engine with them gives the same counts
    $W score $M --trees=training/models/waap-trees.json --legit $D/fresh/sets/csic $D/fresh/sets/readmes --attacks $D/fresh/sets/seclists

(`fresh.py` reads `normalTrafficTraining.txt` of CSIC 2010 as
`data/fresh/raw/csic-normal.txt`, and SecLists' Fuzzing lists as
`data/fresh/raw/<kind>.txt`.)

What was learned getting there:

- The trees see nothing of where a value was or what it was called. In the
  recordings every attack is in a query or body parameter named `p` (`wcp`) or
  `q` (`patt`, the benchmark), so given the name, the trees learned the name.
- Without the doc requests the trees refuse 37% of documentation-like text,
  more than the score table. The recorded sites have almost none of it.
- Nothing a value's text can dilute is a feature. Shares of the value (its
  letters, its spaces), its length, its entropy and its count of words made
  the trees refuse fewer ordinary requests, and let a paragraph of prose
  around an attack take them from catching 98% of attacks to 19%. Every
  feature now only grows as text is added (counts, not shares), and LightGBM's
  monotone constraints keep each from ever lowering the score. Run
  `waf-train score MODEL --trees=FILE --attacks data/padded/1500` after any
  change to the features.
- The line (0.05) is fixed. Chosen anew from the validation sites, as "half
  the score table's false alarms", it ranged from 0.008 to 0.93 over five fits
  of the first features:
  a few hundred refusals decide it.
- Most attacks both engines miss on fresh data have no value the signatures
  find anything in: no scorer catches those.

## Next

- More kinds of attack, and attacks in JSON bodies, headers and cookies.
- New signatures for what nothing matches today (OWASP CRS is Apache 2.0).
- Ordinary and flagged requests from our own sites: the event log keeps the
  query string and, for every request inspection scored, the keywords and the
  value they were found in.
