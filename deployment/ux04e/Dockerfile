# Context: deployment/. The first build step tags the unchanged cloud-job locally.
FROM ux04d:local
COPY --chmod=0555 ux04e/runner.py ux04e/results.py ux04e/scan.py acceptance/benchmark-ux04.py /opt/ux04e/
USER malscan
CMD ["python", "-B", "/opt/ux04e/runner.py"]
