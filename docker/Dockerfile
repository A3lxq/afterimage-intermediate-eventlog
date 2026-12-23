FROM python:3.11-slim

RUN pip install --no-cache-dir -q flask==3.0.3

RUN mkdir -p /opt/app/static/artifacts /opt/app/templates
COPY docker/app.py /opt/app/app.py
COPY docker/generate_artifacts.py /opt/app/generate_artifacts.py
COPY docker/evtx_writer.py /opt/app/evtx_writer.py
COPY docker/generate_flags.py /opt/app/generate_flags.py
COPY docker/templates/ /opt/app/templates/
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 5000

ENTRYPOINT ["/opt/entrypoint.sh"]
