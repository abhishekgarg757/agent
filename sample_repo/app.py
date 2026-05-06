"""
Sample Flask application with a known bug: ZeroDivisionError on /divide endpoint.
This is intentionally broken to simulate an incident for the DevOps Copilot.
"""

from flask import Flask, jsonify, request
import logging
import os

app = Flask(__name__)

os.makedirs("logs", exist_ok=True)
logging.basicConfig(
    filename="logs/app.log",
    level=logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("flask-app")


@app.route("/health")
def health():
    logger.info("Health check OK")
    return jsonify({"status": "ok"}), 200


@app.route("/divide")
def divide():
    """
    BUG: denominator defaults to 0 — always raises ZeroDivisionError.
    Fix: validate denominator != 0 before dividing.
    """
    numerator   = request.args.get("n", 10, type=int)
    denominator = request.args.get("d", 0,  type=int)   # <-- BUG

    logger.info(f"Divide called: {numerator} / {denominator}")

    try:
        result = numerator / denominator                 # <-- raises ZeroDivisionError
        logger.info(f"Result: {result}")
        return jsonify({"result": result}), 200
    except ZeroDivisionError as e:
        logger.error(
            f"ZeroDivisionError on /divide endpoint | numerator={numerator} "
            f"denominator={denominator} | error={str(e)}"
        )
        return jsonify({"error": "Division by zero is not allowed"}), 500


@app.route("/users")
def users():
    logger.info("Users endpoint called")
    return jsonify({"users": ["alice", "bob", "charlie"]}), 200


if __name__ == "__main__":
    app.run(debug=True, port=5000)
