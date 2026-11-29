# Smart Grid Security Simulation

This research project evaluates the effectiveness of HMAC-SHA256 and sequence-number-based replay protection for maintaining data integrity in smart grid communications.

## Security Configurations

- Mode 1: No authentication
- Mode 2: HMAC-SHA256 authentication
- Mode 3: HMAC-SHA256 with replay protection

## Experimental Results

The Python simulation processes 90,000 total transmissions across three security configurations. The results demonstrate that HMAC-SHA256 detects simulated tampering attacks, while sequence-number verification provides additional protection against replay attacks with comparable measured processing times.

## Running the Simulation

Install Matplotlib:

`pip install matplotlib`

Run the program:

`python smart_grid_sim.py`

Experimental data and graphs are automatically generated.

## Author

Gregory Henry Rendon  
University of Texas at San Antonio (UTSA)  
Computer & Network Security — Fall 2026
