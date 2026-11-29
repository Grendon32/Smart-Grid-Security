"""Smart Grid Security Simulation: 1,000 messages compared across three security modes.

Modes:
    1. No authentication
    2. HMAC-SHA256
    3. HMAC-SHA256 plus sequence-number replay protection

This simulation intentionally models ONE smart meter and messages arriving in order.
"""

import hashlib  # Provides the SHA-256 hash algorithm.
import hmac     # Creates and verifies authentication codes with a secret key.
import secrets  # Creates a random secret key instead of hardcoding one.
import time     # Measures the computational overhead of each security mode.
import csv      # Saves experimental results for Excel and the paper.
import statistics  # Calculates the mean and sample standard deviation.
import platform    # Records the computer environment for the paper.
import sys
from pathlib import Path  # Organizes output files in one folder.
from datetime import datetime, timezone


# Optional diagnostic function from the original simulation.
# Not called during the final experiment.
def voltage_check(voltage):
    if voltage < 120:
        print("Low Voltage\n")
    elif 120 <= voltage <= 121.0:
        print("Normal Voltage\n")
    else:
        print("High Voltage\n")


# Calculate electrical power using P = VI.
def calculated_power(voltage, current):
    power = voltage * current
    return power


# Change this one number to test 5, 100, or 1,000 messages.
TRANSMISSION_COUNT = 1000

# All three security modes now run automatically in the same execution.
SECURITY_MODES = (1, 2, 3)

# Repeat the entire experiment 30 times to measure timing variability.
TRIAL_COUNT = 30
MODE_NAMES = {1: "No authentication", 2: "HMAC-SHA256",
              3: "HMAC + replay protection"}

# Generate a 256-bit key for this one simulated meter.
# Real smart grids also need secure key storage, provisioning, and rotation.
secret_key = secrets.token_bytes(32)


def create_test_scenarios(number_of_messages):
    """Create identical test scenarios for all security modes."""
    scenarios = []
    saved_message = None
    saved_sequence = None
    meter_id = "Meter_1"  # Keep one meter so its sequence numbers are comparable.

    for sequence_number in range(1, number_of_messages + 1):
        # Cycle through realistic example measurements instead of letting
        # voltage grow indefinitely as the number of messages increases.
        voltage = 119.5 + 0.5 * ((sequence_number - 1) % 6)
        current = 8.2
        power = calculated_power(voltage, current)  # Your original function.

        message = f"{meter_id}|{sequence_number}|{voltage}|{current}|{power:.2f}"
        received_msg = message
        attack_type = "normal"
        replay_source = None

        # Every group of 10 messages contains 1 tampering attack and
        # 1 replay attack. This gives 800 normal + 100 tampered + 100 replayed
        # messages when TRANSMISSION_COUNT = 1000.
        if sequence_number % 10 == 1:
            # Save an authentic earlier message for the attacker to replay.
            saved_message = message
            saved_sequence = sequence_number

        elif sequence_number % 10 == 3:
            # Attacker modifies ONLY the voltage field, without the secret key.
            # The legitimate sender's HMAC must remain unchanged.
            parts = received_msg.split("|")
            parts[2] = "150.0"
            received_msg = "|".join(parts)
            attack_type = "tampering"

        elif sequence_number % 10 == 5:
            # Attacker resends a previously valid packet (and its original HMAC).
            received_msg = saved_message
            replay_source = saved_sequence
            attack_type = "replay"

        scenarios.append({
            "sequence_number": sequence_number,
            "voltage": voltage,
            "message": message,
            "received_msg": received_msg,
            "attack_type": attack_type,
            "replay_source": replay_source,
        })

    return scenarios


def run_security_mode(security_mode, scenarios):
    """Run one security mode against the shared test scenarios."""
    accepted_count = 0
    declined_count = 0
    tampering_detected = 0
    replays_detected = 0
    normal_rejected = 0
    last_sequence = 0  # Reset replay protection for EACH mode's test run.

    # Store original HMACs so a replayed packet keeps its ORIGINAL valid HMAC.
    # This does not give the attacker the secret key.
    saved_macs = {}

    tot_HMAC_time_ns = 0
    tot_receiver_time_ns = 0

    for record in scenarios:
        message = record["message"]
        received_msg = record["received_msg"]
        sequence_number = record["sequence_number"]
        received_mac = None

        if security_mode in (2, 3):
            # Only authenticated modes generate HMAC-SHA256.
            start_time = time.perf_counter_ns()
            mac = hmac.new(secret_key, message.encode("utf-8"), hashlib.sha256)
            received_mac = mac.hexdigest()
            tot_HMAC_time_ns += time.perf_counter_ns() - start_time

            saved_macs[sequence_number] = received_mac

            if record["attack_type"] == "replay":
                # Replay the authentic tag captured with the old message.
                received_mac = saved_macs[record["replay_source"]]

        # Time the receiver decision consistently across all modes.
        # Includes HMAC and freshness checks where enabled.
        receiver_start = time.perf_counter_ns()

        if security_mode == 1:
            # Mode 1: No HMAC and no sequence check -> accepts every packet.
            accepted = True

        else:
            # Mode 2 and Mode 3: Verify the received HMAC.
            calculated_mac = hmac.new(
                secret_key, received_msg.encode("utf-8"), hashlib.sha256
            )
            Mac_valid = hmac.compare_digest(calculated_mac.hexdigest(), received_mac)

            if not Mac_valid:
                # A changed message has a different HMAC and is rejected.
                accepted = False

            elif security_mode == 2:
                # Mode 2: A valid HMAC passes, including a previously valid replay.
                accepted = True

            else:
                # Mode 3: After HMAC verification, check message freshness.
                message_parts = received_msg.split("|")
                received_sequence = int(message_parts[1])
                accepted = received_sequence > last_sequence

                if accepted:
                    last_sequence = received_sequence

        tot_receiver_time_ns += time.perf_counter_ns() - receiver_start

        # Count both the total decisions and the types of attacks blocked.
        if accepted:
            accepted_count += 1
        else:
            declined_count += 1
            if record["attack_type"] == "tampering":
                tampering_detected += 1
            elif record["attack_type"] == "replay":
                replays_detected += 1
            else:
                normal_rejected += 1

    count = len(scenarios)

    # Convert nanoseconds to microseconds; averages are PER transmitted packet.
    # Mode 1 has no HMAC time, but still has a small receiver-processing time.
    return {
        "mode": security_mode,
        "accepted": accepted_count,
        "rejected": declined_count,
        "tampering_detected": tampering_detected,
        "replays_detected": replays_detected,
        "normal_rejected": normal_rejected,
        "avg_hmac_generation_us": tot_HMAC_time_ns / count / 1000,
        "avg_receiver_processing_us": tot_receiver_time_ns / count / 1000,
        "avg_sender_plus_receiver_us": (
            tot_HMAC_time_ns + tot_receiver_time_ns
        ) / count / 1000,
    }



# Validate every trial, not just the first run.
def validate_results(results, normal_count, tamper_count, replay_count):
    mode = results["mode"]
    expected_tamper = 0 if mode == 1 else tamper_count
    expected_replay = replay_count if mode == 3 else 0
    expected_rejected = expected_tamper + expected_replay
    if not (results["rejected"] == expected_rejected
            and results["tampering_detected"] == expected_tamper
            and results["replays_detected"] == expected_replay
            and results["normal_rejected"] == 0
            and results["accepted"] + results["rejected"]
                == normal_count + tamper_count + replay_count):
        raise RuntimeError(f"Unexpected security results in mode {mode}")


# Export dictionaries as a CSV table, readable in Excel.
def write_csv(filename, rows):
    with filename.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


# Make figures for the research paper using the measured results.
def create_graphs(summary, folder):
    try:
        import matplotlib
        matplotlib.use("Agg")  # Save graphs without opening a window.
        import matplotlib.pyplot as plt
    except ImportError:
        return False

    labels = ["No authentication", "HMAC-SHA256", "HMAC + replay\nprotection"]
    positions = list(range(len(summary)))

    # Graph 1: Separate attack types so their different behavior is visible.
    fig, ax = plt.subplots(figsize=(7.2, 4.3))
    width = 0.34
    ax.bar([x-width/2 for x in positions],
           [r["tampering_detection_pct"] for r in summary], width,
           label="Tampering", color="#2878B5")
    ax.bar([x+width/2 for x in positions],
           [r["replay_detection_pct"] for r in summary], width,
           label="Replay", color="#D98632", hatch="//")
    ax.set_xticks(positions, labels)
    ax.set_ylabel("Attacks detected (%)")
    ax.set_ylim(0, 115)
    ax.set_yticks(range(0, 101, 20))
    ax.legend(loc="upper left", frameon=False)
    ax.set_title("Detection of simulated tampering and replay attacks")
    ax.grid(axis="y", alpha=0.25)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(folder / "attack_detection.png", dpi=300)
    plt.close(fig)

    # Graph 2: Error bars show the sample standard deviation of trial means.
    fig, ax = plt.subplots(figsize=(7.2, 4.3))
    ax.bar(positions, [r["mean_security_us"] for r in summary],
           yerr=[r["sd_security_us"] for r in summary], capsize=5,
           color="#2878B5", width=0.55)
    ax.set_xticks(positions, labels)
    ax.set_ylabel("Security processing time (µs/message)")
    ax.set_title(f"Mean processing time across {TRIAL_COUNT} trials")
    ax.grid(axis="y", alpha=0.25)
    ax.set_axisbelow(True)
    ax.set_ylim(bottom=0)
    fig.text(0.5, 0.015, "Error bars: ±1 sample SD of trial means",
             ha="center", fontsize=9)
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    fig.savefig(folder / "processing_time.png", dpi=300)
    plt.close(fig)
    return True


def main():
    if TRANSMISSION_COUNT < 10 or TRIAL_COUNT < 2:
        raise ValueError("Use at least 10 transmissions and 2 trials.")

    scenarios = create_test_scenarios(TRANSMISSION_COUNT)
    normal_count = sum(s["attack_type"] == "normal" for s in scenarios)
    tamper_count = sum(s["attack_type"] == "tampering" for s in scenarios)
    replay_count = sum(s["attack_type"] == "replay" for s in scenarios)


    # Warm up each mode once, without recording its timing results.
    for mode in SECURITY_MODES:
        warmup = run_security_mode(mode, scenarios)
        validate_results(warmup, normal_count, tamper_count, replay_count)

    # Each trial tests the same data in all three modes.
    # Rotate the execution order so no mode always runs first or last.
    # run_security_mode resets all counters and replay state on each call.
    trial_rows = []
    for trial in range(1, TRIAL_COUNT + 1):
        offset = (trial - 1) % len(SECURITY_MODES)
        order = SECURITY_MODES[offset:] + SECURITY_MODES[:offset]
        for position, mode in enumerate(order, start=1):
            results = run_security_mode(mode, scenarios)
            validate_results(results, normal_count, tamper_count, replay_count)
            trial_rows.append({"trial": trial, "run_order": position, **results})

    # Estimate security overhead against the matching trial's baseline.
    baseline = {r["trial"]: r["avg_sender_plus_receiver_us"]
                for r in trial_rows if r["mode"] == 1}
    for row in trial_rows:
        row["overhead_vs_baseline_us"] = (
            row["avg_sender_plus_receiver_us"] - baseline[row["trial"]])

    # Summarize trial means; standard deviation describes run-to-run variation.
    summary = []
    for mode in SECURITY_MODES:
        rows = [r for r in trial_rows if r["mode"] == mode]
        first = rows[0]  # Counts are identical in every validated trial.
        total_times = [r["avg_sender_plus_receiver_us"] for r in rows]
        overheads = [r["overhead_vs_baseline_us"] for r in rows]
        summary.append({
            "mode": mode,
            "configuration": MODE_NAMES[mode],
            "trials": len(rows),
            "messages_per_trial": TRANSMISSION_COUNT,
            "accepted_per_trial": first["accepted"],
            "rejected_per_trial": first["rejected"],
            "tampering_blocked_per_trial": first["tampering_detected"],
            "replays_blocked_per_trial": first["replays_detected"],
            "normal_rejected_per_trial": first["normal_rejected"],
            "tampering_detection_pct": 100 * first["tampering_detected"] / tamper_count,
            "replay_detection_pct": 100 * first["replays_detected"] / replay_count,
            "overall_detection_pct": 100 * (first["tampering_detected"] + first["replays_detected"]) / (tamper_count + replay_count),
            "mean_hmac_generation_us": statistics.mean(r["avg_hmac_generation_us"] for r in rows),
            "mean_receiver_processing_us": statistics.mean(r["avg_receiver_processing_us"] for r in rows),
            "mean_security_us": statistics.mean(total_times),
            "sd_security_us": statistics.stdev(total_times),
            "mean_overhead_vs_baseline_us": statistics.mean(overheads),
            "sd_overhead_vs_baseline_us": statistics.stdev(overheads),
        })

    # Save outputs next to the Python script. A separate timestamped
    # folder preserves earlier experiment runs instead of overwriting them.
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    folder = Path(__file__).resolve().parent / f"smart_grid_results_{stamp}"
    folder.mkdir()
    write_csv(folder / "timing_trials.csv", trial_rows)
    write_csv(folder / "summary.csv", summary)

    # Save the experimental setup so it can be reported in the paper.
    (folder / "experiment_details.txt").write_text(
        f"UTC time: {datetime.now(timezone.utc).isoformat()}\n"
        f"OS: {platform.platform()}\n"
        f"Machine: {platform.machine()}\n"
        f"Processor: {platform.processor() or 'Not reported'}\n"
        f"Python: {sys.version}\n"
        f"Trials per mode: {TRIAL_COUNT}\n"
        f"Packets per mode per trial: {TRANSMISSION_COUNT}\n"
        f"Normal/tampering/replay: {normal_count}/{tamper_count}/{replay_count}\n"
        "One unrecorded warm-up per mode; cyclic mode order; same deterministic scenarios.\n"
        "Timing: HMAC generation (if enabled) plus receiver security decision.\n"
        "Includes timer and Python control-flow overhead; excludes message creation, attack simulation, network, I/O and result logging.\n"
        "Single meter; ordered delivery; no encryption or availability testing.\n",
        encoding="utf-8")

    # Display only the final research results, not individual messages.
    print("=" * 76)
    print("SMART GRID SECURITY SIMULATION")
    print("=" * 76)
    print(f"Messages per mode per trial: {TRANSMISSION_COUNT}")
    print(f"Trials per mode: {TRIAL_COUNT}")
    print(f"Normal: {normal_count} | Tampering: {tamper_count} | Replay: {replay_count}")

    print("\nSECURITY RESULTS (per trial)")
    print(f"{'Mode':<5}{'Accepted':>10}{'Rejected':>10}{'Tamper':>10}{'Replay':>10}{'Detected (%)':>15}")
    for r in summary:
        print(f"{r['mode']:<5}{r['accepted_per_trial']:>10}{r['rejected_per_trial']:>10}"
              f"{r['tampering_blocked_per_trial']:>10}{r['replays_blocked_per_trial']:>10}"
              f"{r['overall_detection_pct']:>15.1f}")

    print("\nPERFORMANCE RESULTS (microseconds/message)")
    print(f"{'Mode':<5}{'Mean':>12}{'Std. Dev.':>12}{'Overhead':>12}")
    for r in summary:
        print(f"{r['mode']:<5}{r['mean_security_us']:>12.3f}"
              f"{r['sd_security_us']:>12.3f}{r['mean_overhead_vs_baseline_us']:>12.3f}")

    print("\n1 = No authentication | 2 = HMAC-SHA256 | 3 = HMAC + replay protection")
    print(f"All {TRIAL_COUNT * len(SECURITY_MODES)} recorded mode trials passed validation.")
    if create_graphs(summary, folder):
        print("CSV files and graphs saved successfully.")
    else:
        print("CSV files saved. For graphs, install matplotlib: py -m pip install matplotlib")
    print("Results folder:", folder)
    print("=" * 76)


if __name__ == "__main__":
    main()
