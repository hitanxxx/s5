#include "common.h"
#include "http_req.h"
#include "webser.h"
#include "dns.h"
#include "tls_tunnel_s.h"
#include "web_api.h"

typedef struct {
    mem_arr_t *g_api_list;
    ezhash_t *mime_hash;
} g_web_t;
static g_web_t *g_web_ctx = NULL;

static int webser_start(con_t *c);

static int webser_api_find(webser_t *web) {
    int i = 0;
    webser_api_t *api_entry = NULL;
    if (!g_web_ctx->g_api_list) {
        return ERROR;
    }
    for (i = 0; i < g_web_ctx->g_api_list->elem_num; i++) {
        api_entry = mem_arr_get(g_web_ctx->g_api_list, i + 1);
        if (!api_entry) {
            continue;
        }

        if (strlen(api_entry->key) != web->webreq->uri.len) {
            continue;
        }

        if (strncmp(api_entry->key, (char *)web->webreq->uri.data,
                    web->webreq->uri.len)) {
            continue;
        }

        if (web->webreq->method_typ != api_entry->method) {
            continue;
        }

        web->api = api_entry;
        return OK;
    }
    return ERROR;
}

int webser_api_reg(char *key, net_ev_cb cb, enum http_process_status method_type,
                   char http_req_body_need) {
    webser_api_t *p = mem_arr_push(g_web_ctx->g_api_list);
    schk(p, return ERROR);
    int keyn = 0;
    if (strlen(key) > (sizeof(p->key) - 1)) {
        keyn = sizeof(key) - 1;
    } else {
        keyn = strlen(key);
    }
    strncpy(p->key, key, keyn);
    p->handler = cb;
    p->method = method_type;
    p->body_need = http_req_body_need;
    return OK;
}

static int web_calloc(webser_t **webser) {
    webser_t *nweb = mem_alloc(sizeof(webser_t));
    schk(nweb, return ERROR);
    *webser = nweb;
    return OK;
}

static void web_release_c(void *data) {
    webser_t *websrv = data;

    if (websrv->ffd)
        close(websrv->ffd);
    if (websrv->webreq)
        web_req_free(websrv->webreq);
    
    meta_free(websrv->rsp_hdr);
    meta_free(websrv->rsp_payload);
    mem_free(websrv);
}

static void web_exp(ev_timer_t *timer) {
    con_t *c = ev_timer_userdata(timer);
    net_free(c);
    return;
}

static int webser_try_read(con_t *c) {
    char buf[1] = {0};

    int n = recv(c->fd, buf, 1, MSG_PEEK);
    if (n < 0) {
        if ((errno == EAGAIN) || (errno == EWOULDBLOCK)) {
            return AGAIN;
        }
        err("web, peek recv err. [%d] [%s]\n", errno, strerror(errno));
        net_free(c);
        return ERROR;
    }
    if (n == 1) {
        return OK;
    }
    err("web. peek recv peer closed\n");
    net_free(c);
    return ERROR;
}

static int webser_keepalive(con_t *c) {
    webser_t *webc = c->user_data;

    /// clear websrv other object except net con
    if (webc->ffd)
        close(webc->ffd);
    if (webc->webreq)
        web_req_free(webc->webreq);
    
    meta_free(webc->rsp_hdr);
    meta_free(webc->rsp_payload);
    mem_free(webc);

    /// process net con meta remian data
    int remain = meta_getlen(c->meta);
    if (remain) {
        memcpy(c->meta->start, c->meta->pos, remain);
        c->meta->pos = c->meta->start;
        c->meta->last = c->meta->pos + remain;
    } else {
        meta_clr(c->meta);
    }

    c->read_cb = webser_start;
    c->write_cb = NULL;
    return c->read_cb(c);
}

void *webser_rsp_mime(webser_t *webser, char *mimetype) {
    if (mimetype) {
        return ezhash_find(g_web_ctx->mime_hash, mimetype, strlen(mimetype));
    } else {
        return "text/plain";
    }
}

static int webser_rsp_payload_send_api(con_t *c) {
    webser_t *webc = c->user_data;

    if (webc->rsp_payload) {
        int rc = c->send_chain(c, webc->rsp_payload);
        if (rc < 0) {
            if (rc == AGAIN) {
                net_timer_add(c, web_exp, WEB_TMOUT);
                return AGAIN;
            }
            err("web. rsp string send err\n");
            net_free(c);
            return ERROR;
        }
    }
    net_timer_del(c);

    if (webc->webreq->fkeepalive) {
        c->write_cb = webser_keepalive;
        return c->write_cb(c);
    }
    net_free(c);
    return OK;
}

static int webser_rsp_payload_send_ff(con_t *c) {
    webser_t *webc = c->user_data;
    meta_t *meta = webc->rsp_payload;

    for (;;) {
        if (meta_getlen(meta) > 0) {
            int sendn = c->send(c, meta->pos, meta_getlen(meta));
            if (sendn < 0) {
                if (sendn == AGAIN) {
                    net_timer_add(c, web_exp, WEB_TMOUT);
                    return AGAIN;
                }
                err("web. rsp file send err\n");
                net_free(c);
                return ERROR;
            }
            meta->pos += sendn;
            webc->fsend += sendn;
        }
        if (webc->fsend >= webc->fsize)
            break;
        if (meta_getlen(meta) == 0)
            meta_clr(meta);

        if (meta_getfree(meta) > 0) {
            int readn = read(webc->ffd, meta->last, meta_getfree(meta));
            if (readn <= 0) {
                err("web. rsp file read err. [%d] <%d:%d>\n", errno, webc->fsend, webc->fsize);
                net_free(c);
                return ERROR;
            }
            meta->last += readn;
        }
    }
    net_timer_del(c);

    if (webc->webreq->fkeepalive) {
        c->write_cb = webser_keepalive;
        return c->write_cb(c);
    }
    net_free(c);
    return OK;
}

static int webser_rsp_payload_send(con_t *c) {
    webser_t *webc = c->user_data;

    if (webc->type == WEBSER_FILE) {
        schk(OK == meta_alloc(&webc->rsp_payload, WEB_PAYLOAD_LEN - sizeof(meta_t)), {
            net_free(c);
            return ERROR;
        });
        c->write_cb = webser_rsp_payload_send_ff;
        return c->write_cb(c);
    } else if (webc->type == WEBSER_API) {
        c->write_cb = webser_rsp_payload_send_api;
        return c->write_cb(c);
    }
    err("web. req type no support. [%d]\n", webc->type);
    net_free(c);
    return ERROR;
}

static int webser_rsp_hdr_send(con_t *c) {
    webser_t *webc = c->user_data;
    int fpayload = 0;

    int rc = c->send_chain(c, webc->rsp_hdr);
    if (rc < 0) {
        if (rc == AGAIN) {
            net_timer_add(c, web_exp, WEB_TMOUT);
            return AGAIN;
        }
        err("web. rsp header send err\n");
        net_free(c);
        return ERROR;
    }
    net_timer_del(c);

    fpayload = (webc->type == WEBSER_FILE ? (webc->fsize > 0 ? 1 : 0)
                                          : (webc->rsp_payload ? 1 : 0));
    if (fpayload) {
        c->write_cb = webser_rsp_payload_send;
        return c->write_cb(c);
    }
    if (webc->webreq->fkeepalive) {
        c->write_cb = webser_keepalive;
        return c->write_cb(c);
    }
    net_free(c);
    return OK;
}

/// @brief for easy add http rsp header string
/// @param webser
/// @param str
static int webser_rsp_hdrp(con_t *c, const char *str, ...) {
    webser_t *webc = c->user_data;

    va_list argslist;
    const char *args = str;
    char buf[1024] = {0};

    va_start(argslist, str);
    vsnprintf(buf, sizeof(buf) - 1, args, argslist);
    va_end(argslist);

    if (!webc->rsp_hdr) {
        schk(0 == meta_alloc(&webc->rsp_hdr, 4096), {
            net_free(c);
            return ERROR;
        });
    }
    meta_t *n = webc->rsp_hdr;
    meta_t *p = NULL;
    while (n) {
        p = n;
        if (meta_getfree(n) > strlen(buf)) {
            schk(0 == meta_pdata(n, buf, strlen(buf)), return ERROR);
            return OK;
        }
        n = n->next;
    }
    schk(0 == meta_alloc(&n, 4096), {
        net_free(c);
        return ERROR;
    });
    schk(0 == meta_pdata(n, buf, strlen(buf)), {
        net_free(c);
        return ERROR;
    });
    p->next = n;
    return OK;
}

int webser_rsp(con_t *c, int rcode, char *exthdr, void *payload, int payloadn) {
    webser_t *webc = c->user_data;
    int ret = -1;

    do {
        if (webc->type == WEBSER_API && payload && payloadn) {
            schk(OK == meta_alloc(&webc->rsp_payload, payloadn), break);
            schk(OK == meta_pdata(webc->rsp_payload, payload, payloadn), break);
        }

        if (rcode == 200) {
            schk(OK == webser_rsp_hdrp(c, "HTTP/1.1 200 OK\r\n"), break);
        } else if (rcode == 400) {
            schk(OK == webser_rsp_hdrp(c, "HTTP/1.1 400 Bad Request\r\n"), break);
        } else if (rcode == 403) {
            schk(OK == webser_rsp_hdrp(c, "HTTP/1.1 403 Forbidden\r\n"), break);
        } else if (rcode == 404) {
            schk(OK == webser_rsp_hdrp(c, "HTTP/1.1 404 Not Found\r\n"), break);
        } else if (rcode == 414) {
            schk(OK == webser_rsp_hdrp(c, "HTTP/1.1 414 URI Too Long\r\n"), break);
        } else if (rcode == 500) {
            schk(OK == webser_rsp_hdrp(c, "HTTP/1.1 500 Internal Server Error\r\n"), break);
        } else {
            schk(OK == webser_rsp_hdrp(c, "HTTP/1.1 400 Bad Request\r\n"), break);
        }
        schk(OK == webser_rsp_hdrp(c, "Server: s5\r\n"), break);
        schk(OK == webser_rsp_hdrp(c, "Date: %s\r\n", systime_gmt()), break);
        schk(OK == webser_rsp_hdrp(c, "Connection: %s\r\n",
                                  webc->webreq->fkeepalive ? "keep-alive" : "close"), break);
        schk(OK == webser_rsp_hdrp(c, "Content-Length: %d\r\n",
                                  (webc->type == WEBSER_FILE) ? webc->fsize : meta_getlens(webc->rsp_payload)), break);
        if (exthdr) {
            schk(OK == webser_rsp_hdrp(c, "%s", exthdr), break);
        }
        schk(OK == webser_rsp_hdrp(c, "\r\n"), break);
        ret = 0;
    } while (0);

    if (ret != 0) {
        net_free(c);
        return ERROR;
    }

    c->read_cb = webser_try_read;
    c->write_cb = webser_rsp_hdr_send;
    return c->write_cb(c);
}

static int webser_req_file(con_t *c) {
    webser_t *webc = c->user_data;
    struct stat st;
    int http_code = 400;

    char p[2048] = {0};
    const string_t *uri = &webc->webreq->uri;
    int pathn = 0;

    webc->fsize = webc->fsend = 0;
    if (uri->len > 0 && uri->data[uri->len - 1] == '/') {
        pathn = snprintf(p, sizeof(p), "%s%.*s%s",
                         config_get()->http_home, uri->len, (char *)uri->data,
                         config_get()->http_index);
    } else if (uri->len > 0) {
        pathn = snprintf(p, sizeof(p), "%s%.*s",
                          config_get()->http_home, uri->len, (char *)uri->data);
    } else {
        pathn = snprintf(p, sizeof(p), "%s/%s",
                          config_get()->http_home, config_get()->http_index);
    }
    
    if (pathn < 0 || (size_t)pathn >= sizeof(p)) {
        err("web. reqfile path too long. [%d]\n", pathn);
        http_code = 414;
    } else if (0 != stat(p, &st)) {
        err("web. reqfile [%s] stat err. [%d]\n", p, errno);
        if (errno == ENOENT || errno == ENOTDIR) {
            http_code = 404;
        } else if (errno == EACCES) {
            http_code = 403;
        } else {
            http_code = 500;
        }
    } else {
        if (!S_ISREG(st.st_mode)) {
            http_code = 403;
        } else if (st.st_mode & S_IRUSR) {
            webc->ffd = open(p, O_RDONLY);
            if (-1 == webc->ffd) {
                err("web. reqfile [%s] open err. [%d]\n", p, errno);
                webc->ffd = 0;
                http_code = 500;
            } else {
                http_code = 200;
                webc->fsize = st.st_size;
            }
        } else {
            http_code = 403;
        }
    }

    char *postfix = strrchr(p, '.');
    char exthdr[128] = {0};
    sprintf(exthdr, "Content-type: %s\r\n",
            (char *)webser_rsp_mime(webc, postfix));
    return webser_rsp(c, http_code, exthdr, NULL, 0);
}

int webser_req_api(con_t *c) {
    webser_t *webc = c->user_data;
    return webc->api->handler(c);
}

static int webser_req_router(con_t *c) {
    webser_t *webc = c->user_data;

    int rc = webser_api_find(webc);
    if (rc == OK) {
        webc->type = WEBSER_API;
        if (webc->api->body_need && !webc->webreq->payload) {
            return webser_rsp(c, 400, NULL, NULL, 0);
        }
        c->read_cb = webser_req_api;
        c->write_cb = NULL;
    } else {
        webc->type = WEBSER_FILE;
        schk(HTTP_METHOD_GET == webc->webreq->method_typ, {
            net_free(c);
            return ERROR;
        });
        
        char uri[1024] = {0};
        if (webc->webreq->uri.len < 0 ||
            webc->webreq->uri.len >= strlen(uri)) {
            return webser_rsp(c, 414, NULL, NULL, 0);
        } 
        memcpy(uri, webc->webreq->uri.data, webc->webreq->uri.len);
        uri[webc->webreq->uri.len] = '\0';

        schk(!strstr(uri, "../"), {
            net_free(c);
            return ERROR;
        });

        c->read_cb = webser_req_file;
        c->write_cb = NULL;
    }
    return c->read_cb(c);
}

static int webser_req_proc(con_t *c) {
    webser_t *webc = c->user_data;

    int rc = webc->webreq->cb(c, webc->webreq);
    if (rc < 0) {
        if (rc == AGAIN) {
            net_timer_add(c, web_exp, WEB_TMOUT);
            return AGAIN;
        }
        err("web. process req err\n");
        net_free(c);
        return ERROR;
    }
    net_timer_del(c);

    /// if don't have body, excute down
    c->read_cb = webser_req_router;
    c->write_cb = NULL;
    return c->read_cb(c);
}

static int webser_start(con_t *c) {
    webser_t *webc = NULL;
    /// init web connection page and meta memory for use
    if (!c->meta) {
        schk(OK == meta_alloc(&c->meta, 4096), {
            net_free(c);
            return ERROR;
        });
    }

    schk(0 == web_calloc(&webc), {
        net_free(c);
        return ERROR;
    });
    webc->c = c;
    c->user_data = webc;
    c->free_user_data = web_release_c;

    /// start http request parse, try to read http request form socket and parse
    /// it
    schk(webc->webreq = web_req_alloc(), {
        net_free(c);
        return ERROR;
    });

    c->read_cb = webser_req_proc;
    c->write_cb = NULL;
    return c->read_cb(c);
}

int webser_chk_s5_or_web(con_t *c) {
    net_timer_del(c);

    if (!c->meta) {
        schk(OK == meta_alloc(&c->meta, 8192), {
            net_free(c);
            return ERROR;
        });
    }

    while (meta_getlen(c->meta) < 2) {
        int recvd = c->recv(c, c->meta->last, meta_getfree(c->meta));
        if (recvd < 0) {
            if (recvd == ERROR) {
                err("web. recv s5/web route info err\n");
                net_free(c);
                return ERROR;
            } else if (recvd == AGAIN) {
                net_timer_add(c, net_free_timeout, WEB_TMOUT);
                return AGAIN;
            }
        }
        c->meta->last += recvd;
    }

    c->write_cb = NULL;
    if (c->meta->pos[0] == TLS_AUTH_MG1 &&
        c->meta->pos[1] == TLS_AUTH_MG2 &&
        config_get()->s5_mode == TLS_TUNNEL_S_SCRECT) {
        c->read_cb = tls_tunnel_s_start;
    } else {
        c->read_cb = webser_start;
    }
    return c->read_cb(c);
}

int webser_accept_cb_ssl(con_t *c) {
    net_timer_del(c);

    if (!c->ssl) {
        schk(net_ssl_create(c, L_SSL_SERVER) == OK, {
            net_free(c);
            return ERROR;
        });
    }

    if (net_ssl_check_closed(c)) {
        err("web. ssl handshake err\n");
        net_free(c);
        return ERROR;
    }
    
    if (!net_ssl_check_handshaked(c)) {
        int rc = net_ssl_handshake(c);
        if (rc < 0) {
            if (rc == AGAIN) {
                net_timer_add(c, net_free_timeout, WEB_TMOUT);
                return AGAIN;
            }
            err("web. ssl handshake err\n", c);
            net_free(c);
            return ERROR;
        }
    }

    c->read_cb = webser_chk_s5_or_web;
    c->write_cb = NULL;
    return c->read_cb(c);
}

int webser_accept_cb(con_t *c) {
    net_timer_del(c);

    c->read_cb = webser_start;
    c->write_cb = NULL;
    return c->read_cb(c);
}

static int webser_init_mimehash(void) {
    schk(OK == ezhash_create(&g_web_ctx->mime_hash, 97), return ERROR);

    ezhash_add(g_web_ctx->mime_hash, ".html", strlen(".html"), "text/html",
               strlen("text/html"));

    ezhash_add(g_web_ctx->mime_hash, ".js", strlen(".js"),
               "application/x-javascript", strlen("application/x-javascript"));

    ezhash_add(g_web_ctx->mime_hash, ".json", strlen(".json"),
               "application/json", strlen("application/json"));

    ezhash_add(g_web_ctx->mime_hash, ".png", strlen(".png"), "image/png",
               strlen("image/png"));

    ezhash_add(g_web_ctx->mime_hash, ".jpg", strlen(".jpg"), "image/jpeg",
               strlen("image/jpeg"));

    ezhash_add(g_web_ctx->mime_hash, ".jpeg", strlen(".jpeg"), "image/jpeg",
               strlen("image/jpeg"));

    ezhash_add(g_web_ctx->mime_hash, ".gif", strlen(".gif"), "image/gif",
               strlen("image/gif"));

    ezhash_add(g_web_ctx->mime_hash, ".ico", strlen(".ico"), "image/x-icon",
               strlen("image/x-icon"));

    ezhash_add(g_web_ctx->mime_hash, ".css", strlen(".css"), "text/css",
               strlen("text/css"));

    ezhash_add(g_web_ctx->mime_hash, ".txt", strlen(".txt"), "text/plain",
               strlen("text/plain"));

    ezhash_add(g_web_ctx->mime_hash, ".htm", strlen(".htm"), "text/html",
               strlen("text/html"));

    ezhash_add(g_web_ctx->mime_hash, ".mp3", strlen(".mp3"), "audio/mpeg",
               strlen("audio/mpeg"));

    ezhash_add(g_web_ctx->mime_hash, ".m3u8", strlen(".m3u8"),
               "application/x-mpegURL", strlen("application/x-mpegURL"));

    ezhash_add(g_web_ctx->mime_hash, ".ts", strlen(".ts"), "video/MP2T",
               strlen("video/MP2T"));
    return OK;
}

/// @brief webserver module init
/// @param
/// @return
int webser_init(void) {
    int ret = -1;
    schk(!g_web_ctx, return ERROR);

    do {
        schk(g_web_ctx = mem_alloc(sizeof(g_web_t)), return ERROR);

        /// init mime hash
        schk(webser_init_mimehash() == 0, break);

        /// init webserv api data
        schk(mem_arr_create(&g_web_ctx->g_api_list, sizeof(webser_api_t)) == 0,
             break);

        webapi_init();

        for (int i = 0; i < config_get()->http_num; i++) {
            struct sockaddr_in addr;
            memset(&addr, 0x0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_get()->http_arr[i]);
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
            
            schk(OK == net_listen(webser_accept_cb, &addr, 0), return ERROR);
        }
        
        for (int i = 0; i < config_get()->https_num; i++) {
            struct sockaddr_in addr;
            memset(&addr, 0x0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons(config_get()->https_arr[i]);
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
            
            schk(OK == net_listen(webser_accept_cb_ssl, &addr, 1), return ERROR);
        }
        ret = 0;
    } while (0);

    if (0 != ret) {
        if (g_web_ctx) {
            if (g_web_ctx->g_api_list) {
                mem_arr_free(g_web_ctx->g_api_list);
                g_web_ctx->g_api_list = NULL;
            }
            mem_free(g_web_ctx);
            g_web_ctx = 0;
        }
    }
    return (0 == ret ? OK : ERROR);
}

int webser_end(void) {
    if (g_web_ctx) {
        if (g_web_ctx->mime_hash) {
            ezhash_free(g_web_ctx->mime_hash);
            g_web_ctx->mime_hash = NULL;
        }

        if (g_web_ctx->g_api_list) {
            mem_arr_free(g_web_ctx->g_api_list);
            g_web_ctx->g_api_list = NULL;
        }
        mem_free(g_web_ctx);
    }
    return OK;
}
