FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY src ./src
ENV PYTHONPATH=/app/src
ENTRYPOINT ["python3", "-m", "agent_session_reaper.cli"]
CMD ["mcp"]
