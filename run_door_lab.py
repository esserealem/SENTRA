"""Run SENTRA's simulated door monitoring lab."""

import argparse
import json
import logging
from pathlib import Path
import sqlite3
from threading import Event

from src.door_detection import evaluate
from src.door_events import TOPIC, store_event
from src.door_simulator import simulate


def mqtt_client():
    try:
        from paho.mqtt.client import CallbackAPIVersion, Client
    except ImportError as error:
        raise ValueError("Install requirements-door-lab.txt to use MQTT") from error
    return Client(CallbackAPIVersion.VERSION2, manual_ack=True)


def publish(port, repeat):
    client = mqtt_client()
    connected = Event()

    def on_connect(client, userdata, flags, reason, properties):
        if not reason.is_failure:
            connected.set()

    client.on_connect = on_connect
    client.connect("127.0.0.1", port)
    client.loop_start()
    try:
        if not connected.wait(5):
            raise ValueError("Broker did not accept the publisher within five seconds")
        for event in simulate(repeat):
            info = client.publish(TOPIC, event.to_json(), qos=1)
            info.wait_for_publish(timeout=5)
            if not info.is_published():
                raise ValueError(f"No broker acknowledgement for {event.event_id}")
            print(f"published {event.event_id}", flush=True)
    finally:
        client.disconnect()
        client.loop_stop()


def ingest(port, db_path):
    client = mqtt_client()

    def on_connect(client, userdata, flags, reason, properties):
        if reason.is_failure:
            raise ValueError(f"Broker refused connection: {reason}")
        result, _ = client.subscribe(TOPIC, qos=1)
        if result:
            raise ValueError(f"Could not subscribe to {TOPIC}: {result}")

    def on_subscribe(client, userdata, mid, reasons, properties):
        if len(reasons) != 1 or reasons[0].value != 1:
            raise ValueError(f"Broker did not grant QoS 1: {reasons}")
        print(f"Listening on {TOPIC}", flush=True)

    def on_message(client, userdata, message):
        try:
            if message.retain:
                raise ValueError("Retained observations are outside the lab contract")
            event, inserted = store_event(message.payload, db_path)
        except ValueError as error:
            logging.warning("Rejected door observation: %s", error)
        else:
            action = "stored" if inserted else "duplicate"
            print(f"{action} {event.event_id} {event.door_id} {event.observed_at} {event.state}", flush=True)
        if client.ack(message.mid, message.qos):
            raise ValueError(f"Could not acknowledge MQTT message {message.mid}")

    client.on_connect = on_connect
    client.on_subscribe = on_subscribe
    client.on_message = on_message
    client.connect("127.0.0.1", port)
    try:
        result = client.loop_forever()
        if result:
            raise ValueError(f"MQTT loop stopped with error {result}")
    finally:
        client.disconnect()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("data/processed/door_lab.db"))
    parser.add_argument("--port", type=int, default=18883)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("simulate", "publish"):
        commands.add_parser(name).add_argument("--repeat", action="store_true")
    commands.add_parser("ingest")
    commands.add_parser("evaluate")
    args = parser.parse_args()
    try:
        if args.command == "simulate":
            for event in simulate(args.repeat):
                print(event.to_json())
        elif args.command == "publish":
            publish(args.port, args.repeat)
        elif args.command == "ingest":
            ingest(args.port, args.db)
        else:
            if not args.db.is_file():
                raise ValueError(f"Door lab database does not exist: {args.db}")
            print(json.dumps(evaluate(args.db), indent=2))
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Door lab: {error}\n")
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
