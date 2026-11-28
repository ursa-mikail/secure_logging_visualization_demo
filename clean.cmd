@echo off
cd /d "%~dp0"
docker compose down -v --rmi local --remove-orphans
