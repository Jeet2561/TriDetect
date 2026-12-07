# Bundled sample data

These CSV files are compact, stratified slices of the full datasets. They are
small enough to commit (about 3.4 MB total) while keeping every model feature.

| File | Rows | Columns | Label | Notes |
| --- | ---: | ---: | --- | --- |
| `pe_malware_sample.csv` | 5,000 | 78 | `Malware` (0/1) | PE header/section/import features |
| `api_calls_sample.csv` | 1,999 | 251 | `Type` (0/1) | Top 250 API-call features by variance |
| `network_intrusion_sample.csv` | 6,000 | 40 | `class` (`normal`/`anomaly`) | NSL-KDD-style flow features |

The full files remain outside the repository. Point the app at them with:

```bash
IDS_PE_FILE=/path/to/dataset_malwares.csv
IDS_API_FILE=/path/to/API_Functions.csv
IDS_NETWORK_FILE=/path/to/networkintrusion.csv
```

Training uses a stratified sample of at most `IDS_MAX_ROWS` rows (default
20,000). Any column listed as `Name`, `SHA256` or the label column is dropped
before fitting, so uploaded CSVs may include those columns too.

The demo traffic files in the project root (`demo_benign_traffic.csv`,
`demo_malicious_traffic.csv`, `test_traffic.csv`) contain the full 40-column
network schema and can be uploaded directly.
