# Smart Grid Security Simulation

This research project evaluates the effectiveness of HMAC-SHA256 and sequence-number-based replay protection for maintaining data integrity in smart grid communications.

## Security Configurations

- Mode 1: No authentication
- Mode 2: HMAC-SHA256 authentication
- Mode 3: HMAC-SHA256 with replay protection

## Experimental Results

The Python simulation processes 90,000 total transmissions across three security configurations, with 30 trials of 1,000 transmissions per configuration.

| Security Mode | Attack Detection Rate |
|---|---:|
| Mode 1 | 0% |
| Mode 2 | 50% |
| Mode 3 | 100% |

The results demonstrate that HMAC-SHA256 detects simulated tampering attacks, while sequence-number verification provides additional protection against replay attacks with comparable measured processing times.

## Requirements

- Python 3.13 or newer recommended
- Matplotlib for graph generation

The original experiment was conducted using Python 3.14.3 on Windows 11.

## Running the Simulation

Download or clone this repository and open a terminal in the repository folder.

Install Matplotlib:

`python -m pip install matplotlib`

Run the program:

`python smart_grid_sim.py`

All other dependencies are included in the Python standard library.

## Generated Results

The program automatically creates a timestamped results folder containing:

- `summary.csv`
- `timing_trials.csv`
- `experiment_details.txt`
- `attack_detection.png`
- `processing_time.png`

Matplotlib is required to generate the graphs but is not required to execute the core simulation.

Processing times may vary depending on hardware, operating system activity, and the Python environment.

## Author

Gregory Henry Rendon  
University of Texas at San Antonio (UTSA)  
Computer & Network Security — Fall 2026
