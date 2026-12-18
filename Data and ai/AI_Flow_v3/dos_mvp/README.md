# Five-class DoS MVP candidate

This directory contains the fitted XGBoost candidate and an external before/after experiment. The candidate failed the external DoS check and remains experimental. The v1 API serves the previous models. Lateral Movement and Privilege Escalation remain simulation scenarios outside this classifier.

From this directory with the existing AI_Flow_v3 Python environment, run:

    python predict_csv.py path/to/flows.csv new_predictions.csv

For reproduction, first generate Prepared/flows using the parent build_datasets.py. In a separate empty directory run sample_external.py by absolute path. Then run train_evaluate.py with the sample directory as its single argument. The trainer overwrites candidate artifacts in this directory.

Training uses only the old train partition plus 26,237 distinct CIC-IDS2017 Wednesday DoS vectors. Each of four named DoS subtypes contributes at most 8,000 rows. Exact float32 vectors already present in the base train/validation/test are excluded. DDoS, simulation, and host logs are outside training.

External data: official CSE-CIC-IDS2018 S3 bucket, processed CICFlowMeter files on February 14, 15, and 22. The sampler takes twelve evenly spaced 256 KiB byte windows per day and omits boundary records. These are convenience samples, not representative class proportions. The model is frozen before external scoring. The before/after classifiers score the same accepted, disjoint, deduplicated flows. The external sample contains GoldenEye only for DoS, and no Port Scanning. Class aliases and feature aliases are in the training script. The binary baseline is also reported; its positive predictions have no attack-family label.

Feature checks: destination port, forward/backward fields, finite ranges, integer and window sentinel rules, byte rate vs bidirectional total bytes / duration in microseconds. benign_feature_ranges.csv contains min/median/max per feature and source. Historical extractor build/configuration equivalence on raw packets is unverified. evaluation.json contains exclusions, training sources, internal regression, and external counts. Macro accuracy from the old internal test cannot establish external detection.
