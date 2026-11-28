@echo off
cd /d "%~dp0"
docker compose up -d --build --wait && echo YubiVault is running -^> http://localhost:8088
