FROM python:3.12-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV ENVIRONMENT=production

# Set work directory
WORKDIR /app

# Install system dependencies (needed for compiling some python packages like yara-python or numpy)
RUN apt-get update && apt-get install -y \
    build-essential \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy project definition
COPY pyproject.toml .

# Install dependencies via pip
RUN pip install --no-cache-dir .

# Copy project
COPY . .

# Create volume mount point for database persistence
RUN mkdir -p /app/storage/database

# Expose port
EXPOSE 8000

# Run the application
CMD ["sh", "-c", "python seed.py && python main.py"]