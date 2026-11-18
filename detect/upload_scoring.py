"""파일 업로드 검증 우회 시나리오 점수 산정.
Nginx(업로드 URI·요청크기) + Suricata fileinfo(파일명)를 src_ip별 상관분석.
Juice Shop /file-upload 는 모든 업로드를 204로 수용(검증 부재)하므로,
화이트리스트 밖 확장자/이중확장자/크기초과가 '수용됨' 자체가 검증 우회 성공 신호."""
import thresholds as T


def _ext(filename):
    if not filename or "." not in filename:
        return ""
    return filename.rsplit(".", 1)[-1].lower()


def _is_double_ext(filename):
    """report.pdf.js 처럼 화이트리스트 확장자 뒤에 다른 확장자가 붙은 위장 형태."""
    if not filename:
        return False
    parts = filename.lower().split(".")
    if len(parts) < 3:
        return False
    return any(p in T.UPLOAD_ALLOWED_EXT for p in parts[1:-1])


def score_uploads(nginx_uploads, suricata_files):
    """
    nginx_uploads : {src_ip: [ {"request_length": int, "ts": str}, ... ]}
    suricata_files: {src_ip: [ {"filename": str, "size": int, "ts": str}, ... ]}
    반환: {src_ip: {"score", "reasons", "filenames", "bad_count",
                    "max_bytes", "upload_count"}}
    """
    result = {}
    ips = set(nginx_uploads) | set(suricata_files)
    for ip in ips:
        files = suricata_files.get(ip, [])
        posts = nginx_uploads.get(ip, [])
        reasons = []
        score = 0
        bad_files = []
        double_ext = False

        # 1) 파일명/확장자 (Suricata fileinfo)
        for f in files:
            fn = f.get("filename")
            ext = _ext(fn)
            if ext and ext not in T.UPLOAD_ALLOWED_EXT:
                bad_files.append(fn)
                if _is_double_ext(fn):
                    double_ext = True
        if bad_files:
            score += T.UPLOAD_SCORE_BADEXT
            reasons.append("화이트리스트 밖 확장자 업로드 수용: "
                           + ", ".join(sorted(set(bad_files))[:5]))
        if double_ext:
            score += T.UPLOAD_SCORE_DOUBLEEXT
            reasons.append("이중 확장자(위장) 탐지")

        # 2) 크기 초과 (Nginx request_length)
        max_bytes = 0
        for p in posts:
            rl = p.get("request_length", 0)
            if rl > max_bytes:
                max_bytes = rl
        if max_bytes > T.UPLOAD_MAX_BYTES:
            score += T.UPLOAD_SCORE_OVERSIZE
            reasons.append("크기 제한(%dB) 초과 업로드 수용: %dB"
                           % (T.UPLOAD_MAX_BYTES, max_bytes))

        # 3) 반복 업로드 (Nginx POST 횟수)
        if len(posts) >= T.UPLOAD_REPEAT_THRESHOLD:
            score += T.UPLOAD_SCORE_REPEAT
            reasons.append("반복 업로드 %d회(>=%d)"
                           % (len(posts), T.UPLOAD_REPEAT_THRESHOLD))

        if score > 0:
            result[ip] = {
                "score": score,
                "reasons": reasons,
                "filenames": sorted(set(bad_files))[:10],
                "bad_count": len(bad_files),
                "max_bytes": max_bytes,
                "upload_count": len(posts),
            }
    return result
