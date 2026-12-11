#include "json.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    const char *escaped = "{\"s\":\"tail\\\\\\\\\",\"x\":1}";
    jt_token tokens[16];
    int n = jt_parse(escaped, tokens, 16);
    assert(n > 0);
    int value = jt_object_get(escaped, tokens, n, 0, "x");
    assert(value >= 0 && jt_eq(escaped, tokens, value, "1"));

    /* A quote preceded by an escaped backslash still closes the JSON string. */
    char copied[32];
    value = jt_object_get(escaped, tokens, n, 0, "s");
    assert(value >= 0);
    assert(jt_copy(escaped, tokens, value, copied, sizeof(copied)) == 6);
    assert(strcmp(copied, "tail\\\\") == 0);

    const char *nested = "{\"data\":[{\"question\":{\"name\":\"example.org\"},\"answer\":[]}]}";
    n = jt_parse(nested, tokens, 16);
    assert(n > 0);
    int data = jt_object_get(nested, tokens, n, 0, "data");
    assert(data >= 0);
    int entry = data + 1;
    int question = jt_object_get(nested, tokens, n, entry, "question");
    assert(question >= 0);
    int name = jt_object_get(nested, tokens, n, question, "name");
    assert(name >= 0 && jt_eq(nested, tokens, name, "example.org"));

    /* Regression: real querylog pages can exceed the old 50,000-token cap. */
    const size_t count = 60000;
    size_t cap_bytes = count * 2 + 3;
    char *large = malloc(cap_bytes);
    assert(large);
    large[0] = '[';
    size_t pos = 1;
    for (size_t i = 0; i < count; i++) {
        large[pos++] = '0';
        if (i + 1 < count) large[pos++] = ',';
    }
    large[pos++] = ']';
    large[pos] = 0;
    int token_cap = (int)(strlen(large) / 2 + 2);
    jt_token *many = calloc((size_t)token_cap, sizeof(*many));
    assert(many);
    n = jt_parse(large, many, token_cap);
    assert(n == (int)count + 1);
    free(many);
    free(large);

    const char *bad = "{\"x\":\"unterminated}";
    assert(jt_parse(bad, tokens, 16) < 0);
    const char *mismatched = "{\"x\":[1}}";
    assert(jt_parse(mismatched, tokens, 16) < 0);

    puts("json tests: ok");
    return 0;
}
