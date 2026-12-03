/*
-- =============================================================================
-- HERRAMIENTA: pg_tcpcheck
-- REPOSITORIO: github.com/CR0NYM3X/pg_tcpcheck
-- DESCRIPCIÓN: 
--    Verifica la conectividad TCP (estilo telnet) hacia uno o varios destinos 
--    desde el servidor de base de datos. Permite escanear múltiples IPs y 
--    puertos en una sola ejecución.
--
-- PARÁMETROS:
--    - p_targets (TEXT): Lista de destinos separados por coma. 
--      Formatos: '10.0.0.1' (usa puerto default) o '10.0.0.1:8080' (específico).
--    - p_default_port (INT): Puerto a usar si no se especifica uno en la IP.
--    - p_timeout (INT): Tiempo de espera máximo por conexión en segundos.
--    - p_log_level (TEXT): Nivel de verbosidad (notice, log, error, etc.).
--
-- RETORNA: 
--    TABLE (ip INET, port INT, status_connect BOOLEAN)
--
-- SEGURIDAD (Hardening):
--    1. INET Validation: Previene Inyección de Shell mediante casteo nativo.
--    2. SECURITY DEFINER: Requiere privilegios de Superusuario para ejecutarse, 
--       pero puede ser consumida por usuarios limitados.
--    3. SET search_path: Blindaje contra "Search Path Hijacking".
--    4. RBAC: Acceso restringido; REVOKE ALL FROM PUBLIC aplicado por defecto.
--
-- COMPATIBILIDAD: PostgreSQL 9.3+ (Requiere COPY FROM PROGRAM).
-- =============================================================================
*/


CREATE SCHEMA IF NOT EXISTS systools;
 
CREATE OR REPLACE FUNCTION systools.pg_tcpcheck(
    p_targets      TEXT,
    p_default_port INTEGER DEFAULT 5432,
    p_timeout      INTEGER DEFAULT 2,
    p_log_level    TEXT    DEFAULT 'notice'
)
RETURNS TABLE (
    ip             INET,
    port           INTEGER,
    status_connect BOOLEAN,
    latency_ms     NUMERIC(10,2)
)
LANGUAGE plpgsql
SET search_path = pg_temp, fdw, pg_catalog
SECURITY DEFINER
AS $$
DECLARE
    v_target_item TEXT;
    v_raw_host    TEXT;
    v_raw_port    TEXT;
    v_shell_cmd   TEXT;
    v_success     INTEGER;
    v_t0          TIMESTAMPTZ;
BEGIN
    -- 1. Validar nivel de log permitido y timeout seguro
    IF LOWER(p_log_level) NOT IN ('debug5', 'debug4', 'debug3', 'debug2', 'debug1', 'log', 'notice', 'warning', 'error') THEN
        RAISE EXCEPTION 'Nivel de log "%" no válido. Use: debug5..1, log, notice, warning o error.', p_log_level;
    END IF;

    IF p_timeout IS NULL OR p_timeout < 1 OR p_timeout > 30 THEN
        RAISE EXCEPTION 'Timeout TCP inválido (%). Debe estar entre 1 y 30 segundos.', p_timeout;
    END IF;

    -- 2. Aplicar configuración de log localmente para esta función
    PERFORM pg_catalog.set_config('client_min_messages', LOWER(p_log_level), true);

    -- 3. Crear tabla temporal en pg_temp (Silenciamos cualquier aviso de creación con 'error')
    PERFORM pg_catalog.set_config('client_min_messages', 'error', true);
    DROP TABLE IF EXISTS pg_temp.tmp_tcp_check_result;
    CREATE TEMP TABLE pg_temp.tmp_tcp_check_result (res INTEGER);
    PERFORM pg_catalog.set_config('client_min_messages', LOWER(p_log_level), true);

    -- 4. Procesar targets
    FOR v_target_item IN 
        SELECT unnest(string_to_array(replace(p_targets, ' ', ''), ','))
    LOOP
        v_raw_host := NULL;
        v_raw_port := NULL;

        IF v_target_item ~ ':' THEN
            v_raw_host := split_part(v_target_item, ':', 1);
            v_raw_port := split_part(v_target_item, ':', 2);
        ELSE
            v_raw_host := v_target_item;
            v_raw_port := p_default_port::TEXT;
        END IF;

        -- Validación estricta de IP/Puerto (previene inyección en bash)
        BEGIN
            ip   := v_raw_host::INET;
            port := v_raw_port::INTEGER;
            IF port < 1 OR port > 65535 THEN
                RAISE EXCEPTION 'Puerto fuera de rango';
            END IF;
        EXCEPTION WHEN OTHERS THEN
            RAISE NOTICE 'Formato inválido omitido: %', v_target_item;
            CONTINUE;
        END;

        v_shell_cmd := FORMAT(
            'if timeout %s bash -c "echo > /dev/tcp/%s/%s" 2>/dev/null; then echo 1; else echo 0; fi',
            p_timeout,
            host(ip),
            port
        );

        TRUNCATE pg_temp.tmp_tcp_check_result;
        v_t0 := clock_timestamp();
        
        BEGIN
            EXECUTE FORMAT('COPY pg_temp.tmp_tcp_check_result FROM PROGRAM $__$ %s $__$ WITH (DELIMITER ''^'');', v_shell_cmd);
            SELECT res INTO v_success FROM pg_temp.tmp_tcp_check_result LIMIT 1;
            status_connect := (COALESCE(v_success, 0) = 1);
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'Error ejecutando sonda TCP en %:% -> %', host(ip), port, SQLERRM;
            status_connect := FALSE;
        END;

        latency_ms := round(EXTRACT(EPOCH FROM (clock_timestamp() - v_t0))::NUMERIC * 1000.0, 2);

        RETURN NEXT;
    END LOOP;

    DROP TABLE IF EXISTS pg_temp.tmp_tcp_check_result;
    RETURN;
END;
$$;
 

-- HARDENING: Seguridad de accesos
-- Eliminamos cualquier permiso automático para el rol PUBLIC (todos los usuarios)
REVOKE ALL ON FUNCTION systools.pg_tcpcheck(TEXT, INTEGER, INTEGER, TEXT) FROM PUBLIC;

-- Otorgamos permiso solo a roles específicos (ejemplo: administrador de FDW)
-- GRANT EXECUTE ON FUNCTION systools.pg_tcpcheck(TEXT, INTEGER, INTEGER, TEXT) TO tu_usuario;


--- Ejemplo de USO 
-- SELECT * FROM systools.pg_tcpcheck(
--    p_targets   => '10.0.0.1:5432, 10.0.0.2, 10.0.0.3c',
--    p_default_port => 5432,
--    p_timeout   => 2,
--    p_log_level => 'notice'
-- );
 
