#!/bin/bash
set -e

cd "$(dirname "$0")"

git pull
docker-compose down
docker-compose up --build -d
