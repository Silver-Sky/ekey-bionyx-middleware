/*
 * Loxone Programmer block (PicoC) — parser for ekey-bionyx-middleware
 * in text format (FORWARD_FORMAT=text in .env.prod).
 *
 * Inputs (0-based):
 *   T1 (getinputtext(0))  -> Virtual Text Input "api_ekey"
 *                            payload: userId;action;fingerIndex;deviceId;function;timestamp
 *
 * Outputs:
 *   Txt1 = userId
 *   Txt2 = function name OR timestamp (timestamp when function is empty)
 *   Txt3 = deviceId
 *   O1   = fingerIndex
 *   O2   = 1 if last scan was "grant", 0 if "deny"
 *
 * O2 reflects the LAST SCAN's outcome and stays until the next scan.
 * The actual door is opened by the native Loxone Fingerprint chain — this
 * block exists purely to feed the Status block for logging / push.
 *
 * Memory: PicoC heap is tiny. Two buffers, `buf` is reused for every field.
 */

char last[128];
char buf[64];

last[0] = 0;

/* Copy from src up to the next ';' or end of string, max-1 chars.
 * Returns pointer AFTER the ';', or NULL if end of string was reached. */
char* take_field(char* src, char* dst, int max) {
    int i = 0;
    while (*src != ';' && *src != 0 && i < max - 1) {
        dst[i++] = *src++;
    }
    dst[i] = 0;
    if (*src == ';') return src + 1;
    return NULL;
}

while (TRUE) {
    char* s = getinputtext(0);   /* T1 */

    /* Only parse when the input actually changed. */
    if (s != NULL && strcmp(s, last) != 0) {
        strncpy(last, s, 127);
        last[127] = 0;

        char* p = s;

        /* userId -> Txt1 */
        p = take_field(p, buf, 64);
        setoutputtext(0, buf);

        /* action -> O2 (1 = "grant", else 0) */
        if (p != NULL) { p = take_field(p, buf, 64); } else { buf[0] = 0; }
        if (strcmp(buf, "grant") == 0) {
            setoutput(1, 1);
        } else {
            setoutput(1, 0);
        }

        /* fingerIndex -> O1 */
        if (p != NULL) { p = take_field(p, buf, 64); } else { buf[0] = 0; }
        setoutput(0, atoi(buf));

        /* deviceId -> Txt3 */
        if (p != NULL) { p = take_field(p, buf, 64); } else { buf[0] = 0; }
        setoutputtext(2, buf);

        /* function -> Txt2; if empty, fall back to timestamp. */
        if (p != NULL) { p = take_field(p, buf, 64); } else { buf[0] = 0; }
        if (buf[0] == 0) {
            if (p != NULL) { take_field(p, buf, 64); } else { buf[0] = 0; }
        }
        setoutputtext(1, buf);
    }

    sleep(100);
}
