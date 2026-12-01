pipeline {
    agent any

    environment {
        APP_NAME        = "tiendasegura"
        DOCKER_NETWORK  = "devsecops-net"
        IMAGE_TAG       = "tiendasegura:${BUILD_NUMBER}"
        ZAP_CONTAINER   = "zap-scan-${BUILD_NUMBER}"
        ZAP_REPORT      = "zap_report.html"
    }

    stages {
        stage('1. Checkout') {
            steps {
                echo "=== [SDLC] Obteniendo código fuente desde Git ==="
                checkout scm
                sh 'git log -1 --stat'
            }
        }

        stage('2. Construcción (Build Docker)') {
            steps {
                echo "=== [BUILD] Construyendo imagen Docker de TiendaSegura ==="
                sh "docker build -t ${IMAGE_TAG} -t ${APP_NAME}:latest ."
            }
        }

        stage('3. Revisión SAST (Bandit) y Dependencias (pip-audit)') {
            steps {
                echo "=== [SAST] Analizando código fuente con Bandit ==="
                sh '''
                    docker run --rm --user root --entrypoint sh ${IMAGE_TAG} -c \
                        "pip install -q bandit && bandit -r /app/app.py -f txt" \
                        > bandit_report.txt || true
                    cat bandit_report.txt
                '''

                echo "=== [SCA] Auditando dependencias de requirements.txt con pip-audit ==="
                sh '''
                    docker run --rm --user root --entrypoint sh ${IMAGE_TAG} -c \
                        "pip install -q pip-audit && pip-audit -r /app/requirements.txt" \
                        > pip_audit_report.txt 2>&1 || true
                    cat pip_audit_report.txt
                '''
            }
        }

        stage('4. Despliegue (Deploy Contenedor)') {
            steps {
                echo "=== [DEPLOY] Desplegando TiendaSegura en red ${DOCKER_NETWORK} ==="
                sh '''
                    docker network inspect ${DOCKER_NETWORK} >/dev/null 2>&1 || docker network create ${DOCKER_NETWORK}
                    docker rm -f ${APP_NAME} >/dev/null 2>&1 || true
                    docker run -d \
                        --name ${APP_NAME} \
                        --network ${DOCKER_NETWORK} \
                        -p 5000:5000 \
                        -e DEBUG_METRICS=1 \
                        ${IMAGE_TAG}
                '''

                echo "=== [SMOKE TEST] Verificando /health y /metrics ==="
                sh '''
                    for i in $(seq 1 15); do
                        if curl -sf http://${APP_NAME}:5000/health | grep -q '"ok"'; then
                            echo "Salud OK en intento $i"
                            curl -sf http://${APP_NAME}:5000/metrics | head -n 10
                            exit 0
                        fi
                        sleep 2
                    done
                    echo "ERROR: La aplicación no respondió en /health"
                    docker logs ${APP_NAME}
                    exit 1
                '''
            }
        }

        stage('5. Pruebas Automatizadas de Seguridad (OWASP ZAP)') {
            steps {
                echo "=== [DAST] Ejecutando escaneo OWASP ZAP sobre http://${APP_NAME}:5000 ==="
                script {
                    sh "docker rm -f ${ZAP_CONTAINER} >/dev/null 2>&1 || true"
                    def zapExitCode = sh(
                        script: """
                            docker run \
                                --name ${ZAP_CONTAINER} \
                                --network ${DOCKER_NETWORK} \
                                --user root \
                                ghcr.io/zaproxy/zaproxy:stable \
                                sh -c "mkdir -p /zap/wrk && zap-baseline.py -t http://${APP_NAME}:5000 -r ${ZAP_REPORT}"
                        """,
                        returnStatus: true
                    )
                    echo "OWASP ZAP finalizó con código de salida: ${zapExitCode} (0=OK, 2=Warnings, 1=Failures)"

                    sh """
                        docker cp ${ZAP_CONTAINER}:/zap/wrk/${ZAP_REPORT} ./${ZAP_REPORT}
                        docker rm -f ${ZAP_CONTAINER} >/dev/null 2>&1 || true
                        ls -lh ./${ZAP_REPORT}
                    """
                }
            }
        }
    }

    post {
        always {
            echo "=== [TRAZABILIDAD] Archivando reportes de seguridad del Build #${BUILD_NUMBER} ==="
            archiveArtifacts artifacts: 'zap_report.html,bandit_report.txt,pip_audit_report.txt', allowEmptyArchive: true
        }
        success {
            echo "Pipeline DevSecOps completado exitosamente para Build #${BUILD_NUMBER}."
        }
        failure {
            echo "Pipeline DevSecOps falló en Build #${BUILD_NUMBER}. Revise los logs y artefactos."
        }
    }
}
