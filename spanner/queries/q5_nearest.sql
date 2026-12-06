-- Q5: nearest existing detections by exact KNN (SQL, not GQL). Offline stand-in: foundry.dedup.
SELECT d.detection_id, d.title,
       COSINE_DISTANCE(d.desc_embedding, @query_vec) AS dist
FROM Detection d
WHERE d.status IN ('APPROVED', 'TESTS_PASSED')
  AND d.desc_embedding IS NOT NULL
ORDER BY dist
LIMIT 5;
