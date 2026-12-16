FROM python:3.12-slim
WORKDIR /opt/atlas
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -r -u 10001 atlas && install -d -o atlas -m 700 /var/lib/atlas
# v3 layout: legacy entry shims at root + package under src/atlasec, plus data catalogs.
COPY *.py schema.sql ./
COPY src ./src
COPY migrations ./migrations
COPY cve_poc ./cve_poc
COPY repro_labs ./repro_labs
COPY static ./static
ENV ATLAS_STATE=/var/lib/atlas PYTHONDONTWRITEBYTECODE=1
USER 10001
CMD ["python","-m","gunicorn","--bind","0.0.0.0:4186","--workers","1","--threads","4","app:app"]
