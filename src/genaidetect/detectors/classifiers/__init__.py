"""Optional forensic classifier plugins (spec 5.6).

Forensic classifiers are optional, disabled-by-default, and must ship a model card
(task, training data, evaluated generators/transformations, TPR at fixed FPR,
AUROC, calibration error, known limitations, checksum/version). None are bundled in
the v1 minimal build. A classifier plugin registers itself through the
``genaidetect.detectors`` entry-point group and emits only
``forensic_classifier`` evidence — it must never emit ``verified_provider_generated``
or ``watermark_detected``.
"""
