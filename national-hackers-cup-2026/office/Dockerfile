FROM python:3-alpine

WORKDIR /srv
COPY Agent_Clearance_Terminal.xlsx ./

EXPOSE 8000
CMD ["python3", "-m", "http.server", "8000", "--bind", "0.0.0.0"]
