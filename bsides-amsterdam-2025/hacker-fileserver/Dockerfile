FROM php:apache

COPY src /var/www/html/

RUN mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini" \
    && mkdir -p /var/www/html/uploads \
    && chown www-data:www-data /var/www/html/uploads

EXPOSE 80
CMD echo "${FLAG:-CTF{f4k3_fl4g_f0r_t3st1ng\}}" > /flag_$(openssl rand -hex 8).txt && \
    unset FLAG && \
    apache2-foreground
