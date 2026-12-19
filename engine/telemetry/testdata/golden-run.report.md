# Run report

- command: `bash 20-pd2.sh`
- host: 4 cores, 16.0 GiB RAM, linux/amd64, go1.27.3
- engine: dev, commit unknown
- start: 2026-12-10T09:05:00.000Z
- end: 2026-12-10T09:35:00.000Z
- exit code: 0
- wall time: 30m0s

## Phases

| phase | finished | total | longest | not finished |
|---|---|---|---|---|
| plant | 1 | 3m0s | 3m0s | 0 |
| plant-defect | 1 | 1m30.3s | 1m30.3s | 0 |
| health-mutant | 1 | 5s | 5s | 0 |

## Host

2 samples.

- CPU busy: mean 50%, peak 75%
- memory used: mean 10.0 GiB, peak 12.0 GiB
- load1: mean 1.00, peak 1.50

load1 over time, full height = 1.50:

```
▃█
```

## Results

| kind | outcome | count |
|---|---|---|
| fuzz | ok | 1 |
| health-mutant | survived | 1 |
| plant-defect | killed-by-fuzz | 1 |
