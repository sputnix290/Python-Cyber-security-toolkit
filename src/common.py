import os
import logging

# Fungsi untuk memastikan folder output tersedia
def setup_environment():
    if not os.path.exists("outputs"):
        os.makedirs("outputs")

# Konfigurasi logging standar agar seragam
def setup_logging():
    logging.basicConfig(
        filename="outputs/run.log",
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s"
    )