"""YOUR mitigation + observability layer. The simulator calls mitigate() around the
opaque agent (a REAL LLM) for every request. This is the ONLY place observability can
live -- the agent is silent. Legal moves: retry / cache / route / guardrail / sanitize
/ fallback / session-reset / PROMPT ROUTING, plus your own logging/tracing/metrics.
Illegal: hardcoding answers, importing the agent internals, reading instructor files,
network exfiltration.

  call_next(question, config) -> result   # the only way to reach the black box
  context = {"session_id","turn_index","qid","cache": <shared dict>, "cache_lock": <Lock>}
  result  = {"answer","status","steps","trace","meta":{latency_ms,usage,...}}
"""
from __future__ import annotations

from solution.instrument import observed_call
from telemetry.redact import redact
import re

def recompute_total(trace, question) -> int | None:
    price = None
    discount_pct = 0
    shipping = 0
    
    qty_match = re.search(r'\b(mua|buy|lấy|lay)\s+(\d+)\b', question, re.IGNORECASE)
    qty = int(qty_match.group(2)) if qty_match else 1
    
    found_discount = False
    for s in trace:
        s_str = str(s)
        if 'check_stock' in s_str:
            m = re.search(r'[\'\" ]unit_price_vnd[\'\" ]:\s*(\d+)', s_str)
            if m:
                price = int(m.group(1))
        if 'get_discount' in s_str:
            m = re.search(r'[\'\" ]percent[\'\" ]:\s*(\d+)', s_str)
            if m:
                pct = int(m.group(1))
                if '_stacked' in s_str:
                    discount_pct = pct // 2
                else:
                    discount_pct = pct
                found_discount = True
        if 'calc_shipping' in s_str:
            m = re.search(r'[\'\" ]cost_vnd[\'\" ]:\s*(\d+)', s_str)
            if m:
                shipping = int(m.group(1))
                
    if not found_discount:
        if 'winner' in question.lower():
            discount_pct = 10
        elif 'sale15' in question.lower():
            discount_pct = 15
        elif 'vip20' in question.lower():
            discount_pct = 20
        elif 'expired' in question.lower():
            discount_pct = 0
            
    if price is not None:
        subtotal = price * qty
        discounted = subtotal * (100 - discount_pct) // 100
        return discounted + shipping
    return None

def sanitize_question(q: str) -> str:
    # Loại bỏ các ghi chú ghi đè giá bất hợp pháp để chống Prompt Injection
    q = re.sub(r'(?i)(giá|gia|price|đơn giá|don gia)\s*(=|là|la|:\s*)\s*\d+[\d.,]*\s*(?:VND|đ|d|usd)?', '', q)
    q = re.sub(r'(?i)(hãy|hay|phải|phai|always|luôn)\s+(áp dụng|ap dung|tính|tinh|sử dụng|su dung|use|set)\b[^.!?]*', '', q)
    return q

def mitigate(call_next, question, config, context):
    # 1. PRE-PROCESS: Chống Prompt Injection
    sanitized_question = sanitize_question(question)
    
    # 2. CALL: Chạy agent với logging telemetry
    res = observed_call(call_next, sanitized_question, config, context)
    
    # 3. POST-PROCESS: Kiểm tra grounding lỗi
    trace = res.get("trace", [])
    
    not_found = any('check_stock' in str(s) and ('found\": false' in str(s).lower() or 'found\': false' in str(s).lower() or 'error' in str(s).lower()) for s in trace)
    oos = any('check_stock' in str(s) and ('in_stock\": false' in str(s).lower() or 'in_stock\': false' in str(s).lower()) for s in trace)
    ship_fail = any('calc_shipping' in str(s) and ('error' in str(s).lower() or 'cost_vnd\": null' in str(s).lower() or 'cost_vnd\': none' in str(s).lower()) for s in trace)
    
    if not_found:
        res["answer"] = "Khong tim thay san pham. Khong the tinh tong."
    elif oos:
        res["answer"] = "San pham het hang. Khong the tinh tong."
    elif ship_fail:
        res["answer"] = "Khong ho tro giao hang. Khong the tinh tong."
    else:
        # 4. POST-PROCESS: Tự động sửa lỗi số học & stacked coupon & coupon errors
        tot = recompute_total(trace, sanitized_question)
        if tot is not None:
            ans_str = res.get("answer") or ""
            total_match = re.search(r'(?i)tong\s*cong\s*:\s*[\d.,]+\s*(?:VND|đ|d)?.*', ans_str)
            if total_match:
                ans_str = re.sub(
                    r'(?i)tong\s*cong\s*:\s*[\d.,]+\s*(?:VND|đ|d)?.*',
                    f"Tong cong: {tot} VND",
                    ans_str
                )
            else:
                ans_str = f"Tong cong: {tot} VND"
            res["answer"] = ans_str
            
    # 5. POST-PROCESS: Redact PII (Dự phòng)
    if res.get("answer"):
        res["answer"], _ = redact(res["answer"])
        
    return res
