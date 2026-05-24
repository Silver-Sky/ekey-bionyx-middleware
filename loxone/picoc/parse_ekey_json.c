/*
 * Loxone Programmer block (PicoC) — JSON parser for ekey-bionyx-middleware
 *
 * Input (0-based):
 *   T1 (getinputtext(0))  -> Virtual Text Input "api_ekey" with JSON
 *
 * Outputs:
 *   Txt1 = userId
 *   Txt2 = function name OR timestamp (timestamp when function is empty)
 *   Txt3 = deviceId
 *   O1   = fingerIndex
 *   O2   = 1 if last scan was "grant", 0 if "deny"
 *
 * O2 reflects the LAST SCAN's outcome and stays until the next scan.
 * Door opening is handled by the native Loxone Fingerprint chain; this
 * block feeds the Status block for logging / push.
 */

char last[128];
char buf[64];

last[0] = 0;

void extract_quoted(char* src, char* dst, int max) {
    int i = 0;
    while (*src != '"' && *src != 0 && i < max - 1) {
        dst[i++] = *src++;
    }
    dst[i] = 0;
}

while (TRUE) {
    char* json = getinputtext(0);   /* T1 */

    if (json != NULL && strcmp(json, last) != 0) {
        strncpy(last, json, 127);
        last[127] = 0;

        char* p = strstr(json, "\"userId\":\"");
        if (p != NULL) { extract_quoted(p + 10, buf, 64); setoutputtext(0, buf); }

        p = strstr(json, "\"result\":\"");
        if (p != NULL) {
            extract_quoted(p + 10, buf, 64);
            if (strcmp(buf, "grant") == 0) {
                setoutput(1, 1);
            } else {
                setoutput(1, 0);
            }
        }

        p = strstr(json, "\"fingerIndex\":");
        if (p != NULL) setoutput(0, atoi(p + 14));

        p = strstr(json, "\"deviceId\":\"");
        if (p != NULL) { extract_quoted(p + 12, buf, 64); setoutputtext(2, buf); }

        /* function -> Txt2; fall back to timestamp if function is empty. */
        buf[0] = 0;
        p = strstr(json, "\"function\":\"");
        if (p != NULL) extract_quoted(p + 12, buf, 64);
        if (buf[0] == 0) {
            p = strstr(json, "\"timestamp\":\"");
            if (p != NULL) extract_quoted(p + 13, buf, 64);
        }
        setoutputtext(1, buf);
    }

    sleep(100);
}
