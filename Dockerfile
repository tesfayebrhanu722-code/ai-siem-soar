# Use a lightweight official Python image
FROM python:3.10-slim

# Install system dependencies
RUN apt-get update && apt-get install -y iptables sudo iproute2 && rm -rf /var/lib/apt/lists/*

# Set up the working directory inside the container
WORKDIR /app

# Copy the requirements and install them
COPY requirements.txt .

# INCREASE TIMEOUT to fix the download error!
RUN pip install --no-cache-dir --default-timeout=1000 -r requirements.txt

# Copy all your code into the container
COPY . .

# Set the Python path so the folders can talk to each other
ENV PYTHONPATH=/app/Backend

# Command to start the SOC Backend
CMD ["uvicorn", "Backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
