-- Q7: keyword search over detection titles and descriptions.
SELECT d.detection_id, d.title, SCORE(d.title_tokens, @q) + SCORE(d.desc_tokens, @q) AS score
FROM Detection d
WHERE SEARCH(d.title_tokens, @q) OR SEARCH(d.desc_tokens, @q)
ORDER BY score DESC
LIMIT 20;
