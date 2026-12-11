// Pipeline de seguridad (CI) para la auditoría de SecureDev.
// Automatiza SAST (Bandit), análisis de dependencias (pip-audit) y DAST (OWASP ZAP).
// Pensado para un Jenkins en Docker (jenkins/jenkins:lts) con el plugin Docker
// Pipeline y acceso al socket de Docker del host.
pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
    }

    environment {
        APP_DIR = 'corregida'
        REPORTS = 'reportes'
    }

    stages {

        stage('Preparación') {
            steps {
                sh 'mkdir -p ${REPORTS}'
                sh 'python3 -m venv .venv'
                sh '. .venv/bin/activate && pip install --upgrade pip && pip install -r ${APP_DIR}/requirements.txt bandit pip-audit'
            }
        }

        stage('SAST - Bandit') {
            steps {
                // Falla el build si hay hallazgos de severidad media o alta.
                sh '''. .venv/bin/activate
                      bandit -r ${APP_DIR} -f html -o ${REPORTS}/bandit.html || true
                      bandit -r ${APP_DIR} -ll -iii'''
            }
        }

        stage('Dependencias - pip-audit') {
            steps {
                // Evidencia: audita el baseline vulnerable (informativo, no corta el build).
                sh '''. .venv/bin/activate
                      pip-audit -r requirements.txt -f json -o ${REPORTS}/pip-audit-baseline.json || true
                      pip-audit -r requirements.txt || true'''
                // Gate: la app corregida NO debe tener CVE conocido.
                sh '. .venv/bin/activate && pip-audit -r ${APP_DIR}/requirements.txt'
            }
        }

        stage('Levantar app') {
            steps {
                sh '''. .venv/bin/activate
                      cd ${APP_DIR} && python3 create_db_secure.py
                      SECRET_KEY=ci-secret nohup python3 app_secure.py > ../${REPORTS}/app.log 2>&1 &
                      sleep 5'''
            }
        }

        stage('DAST - OWASP ZAP') {
            steps {
                sh '''docker run --rm --network host \
                        -v ${WORKSPACE}/${REPORTS}:/zap/wrk:rw \
                        zaproxy/zap-stable zap-baseline.py \
                        -t http://127.0.0.1:5000 -r zap.html -I'''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reportes/**', allowEmptyArchive: true
            sh 'pkill -f app_secure.py || true'
        }
        failure {
            echo 'Pipeline fallido: revisar los reportes de Bandit, pip-audit o ZAP.'
        }
    }
}
