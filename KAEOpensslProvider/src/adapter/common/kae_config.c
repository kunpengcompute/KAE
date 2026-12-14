/*
 * Copyright (C) 2019. Huawei Technologies Co.,Ltd.All rights reserved.
 *
 * Description: This file provides implementation of configuration file reading for the KAE engine
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "kae_config.h"

int kae_drv_findsection(FILE *stream, const char *v_pszSection)
{
    char line[256];  // array length:256
    char *pos = NULL;
    size_t section_len = strlen(v_pszSection);

    while (!feof(stream)) {
        if (fgets(line, sizeof(line), stream) == NULL)
            return -1;

        pos = line;
        if (*(pos++) != '[')
            continue;

        if (memcmp(pos, v_pszSection, section_len) == 0) {
            pos += section_len;
            if (*pos == ']')
                return 0;
        }
    }

    return -1;
}

static int kae_drv_get_value(const char *pos, char *value, size_t value_size)
{
    size_t len;

    pos += strspn(pos, " \t");
    len = strcspn(pos, ";\r\n");
    while (len > 0 && (pos[len - 1] == ' ' || pos[len - 1] == '\t'))
        len--;
    if (len == 0 || len >= value_size)
        return -1;

    memcpy(value, pos, len);
    value[len] = '\0';
    return 0;
}

static int kae_drv_find_item(FILE *stream, const char *v_pszItem, char *v_pszValue, size_t value_size)
{
    char line[256];  // array length:256
    char *pos = NULL;

    while (!feof(stream)) {
        if (fgets(line, sizeof(line), stream) == NULL)
            return -1;

        if (strstr(line, v_pszItem) != NULL) {
            pos = strstr(line, "=");
            if (pos != NULL) {
                pos++;
                if (strpbrk(pos, ";\r\n") == NULL && !feof(stream))
                    return -1;
                return kae_drv_get_value(pos, v_pszValue, value_size);
            }
        }

        if ('[' == line[0])
            break;
    }

    return -1;
}

int kae_drv_get_item(const char *config_file, const char *v_pszSection, const char *v_pszItem,
    char *v_pszValue, size_t value_size)
{
    FILE *stream;
    int retvalue = -1;

    stream = fopen(config_file, "r");
    if (stream == NULL)
        return -1;

    if (kae_drv_findsection(stream, v_pszSection) == 0)
        retvalue = kae_drv_find_item(stream, v_pszItem, v_pszValue, value_size);

    fclose(stream);

    return retvalue;
}
