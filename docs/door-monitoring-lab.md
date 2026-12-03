# SENTRA v1.1 door monitoring lab

The Python simulator replays 8 labeled door sessions as 16 timestamped state transitions. A local MQTT subscriber validates and stores the transitions in SQLite, and the evaluator reconstructs completed door sessions from those rows. All observations are synthetic. Hardware validation is pending.

![SENTRA door lab evidence from two verified local MQTT replays](screenshots/door-lab-evidence.png)

## Door telemetry contract

| Field | Meaning |
| --- | --- |
| `schema_version` | Integer `1` |
| `event_id` | UUIDv5 using the standard URL namespace and the name `sentra:door:v1:<door_id>:<utc_timestamp>:<state>` |
| `door_id` | Lowercase ASCII identifier, 1–64 characters, starting with a letter or digit and allowing hyphens after the first character |
| `observed_at` | ISO 8601 timestamp with an explicit UTC offset and optional 1–6 fractional digits. The canonical form uses UTC, six fractional digits, and `Z`. |
| `state` | `open` or `closed` |

Publish UTF-8 JSON to `sentra/lab/v1/door-state` with QoS 1 and retain disabled. Reuse the original observation timestamp when retrying so the ID remains stable. SQLite enforces uniqueness by ID, and the consumer acknowledges valid observations after the transaction commits. The consumer logs and acknowledges malformed payloads so they can be discarded. The lab uses a live subscriber with a clean MQTT session. Start ingestion before publishing and replay the fixtures after an interruption.

## Run locally

Clone the feature branch and open it with Python 3.12:

```sh
git clone --branch feature/door-monitoring-lab https://github.com/esserealem/SENTRA.git
cd SENTRA
```

Preview the simulated telemetry and run the tests:

```sh
python run_door_lab.py simulate
python -m unittest discover -s tests -v
```

Install the MQTT client and start Eclipse Mosquitto with Docker. This maps the anonymous lab listener to IPv4 loopback only.

```sh
python -m pip install -r requirements-door-lab.txt
docker run --rm --name sentra-door-mqtt -p 127.0.0.1:18883:1883 -v "${PWD}/config/door-lab-mosquitto.conf:/mosquitto/config/mosquitto.conf:ro" eclipse-mosquitto:2
```

In a second terminal, start the consumer and wait for its `Listening on` message:

```sh
python run_door_lab.py ingest
```

In a third terminal, publish each observation twice. On an empty lab database, the subscriber prints 16 `stored` and 16 `duplicate` lines. Repeating the command against the same database adds zero rows. After the subscriber has processed the messages, run the evaluation:

```sh
python run_door_lab.py publish --repeat
python run_door_lab.py evaluate
```

The default database is `data/processed/door_lab.db`. To replay against an empty database, pass `--db data/processed/another_lab.db` before both the `ingest` and `evaluate` subcommands. Pass `--port` before the `ingest` and `publish` subcommands to use another loopback port. The demo uses local software and requires no paid services.

## Apply the lab to a different site policy

Use the simulator to test a scenario such as a delivery that keeps a staff door open or authorized maintenance after closing. Set the opening time, duration, and expected alert in [evaluation.csv](../data/door_lab/evaluation.csv). Keep training examples in [training.csv](../data/door_lab/training.csv) and adjust the schedule and hold-open threshold in [`policy_alert`](../src/door_detection.py) for your site. Replay into a fresh database, then compare which expected alerts each detector missed and which routine visits it flagged.

For a hardware pilot, a door contact and MQTT publisher can use the same event contract. A live held-open alert would require a timer that runs while the door is still open. Validate sensor readings on site and use an authenticated broker before connecting real devices.

## Expected behavior and measured results

The baseline flags openings outside 08:00–18:00 Jakarta time (UTC+07:00) and sessions open for at least 60 seconds. Both detectors score completed sessions during replay, so held-open alerts are evaluated after a close. The anomaly detector fits medians and scaled median absolute deviations from 8 earlier normal sessions in [training.csv](../data/door_lab/training.csv). It scores circular time-of-day distance and unusually long openings and flags a session when either standardized distance reaches 3. The separate [evaluation.csv](../data/door_lab/evaluation.csv) contains hand-labeled scenarios on later dates. The detectors get opening time and duration, while labels also reflect scenario context such as maintenance authorization.

| Scenario | Expected alert | Rules | Anomaly |
| --- | --- | --- | --- |
| Normal opening | No | No | No |
| After-hours opening | Yes | Yes | No |
| Door held open for 125 seconds | Yes | Yes | Yes |
| Authorized overnight maintenance | No | Yes | No |
| Unattended door before the 60-second threshold | Yes | No | Yes |
| Authorized daytime delivery | No | No | Yes |
| Unauthorized opening at 18:00 | Yes | Yes | No |
| Normal late-afternoon opening | No | No | No |

| Detector | True positives | True negatives | False positives | False negatives |
| --- | ---: | ---: | ---: | ---: |
| Rule-based baseline | 3 | 3 | 1 | 1 |
| Anomaly detector | 2 | 3 | 1 | 2 |

The rules caught both unauthorized openings by time of day and missed the shorter unattended opening. The anomaly detector caught that shorter opening and flagged a legitimate delivery of similar duration. These counts describe eight synthetic sessions on one simulated door.
