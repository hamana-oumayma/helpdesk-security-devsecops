// Jenkins Linux agent label 'linux-docker': Docker, kind, kubectl, Python3 required.
// Mandatory end-to-end demo: enable RUN_K8S, and configure 'helpdesk-zap-user'.
pipeline {
    agent { label 'linux-docker' }
    options { timestamps(); disableConcurrentBuilds(); timeout(time: 35, unit: 'MINUTES') }
    parameters {
        booleanParam(name: 'RUN_K8S', defaultValue: false,
                     description: 'Activer sur agent Linux avec kind, kubectl, Kyverno et secret K8s installes')
    }
    environment {
        IMAGE_TAG = 'helpdesk-security:local'
    }
    stages {
        stage('Unit + security regression tests') {
            steps {
                sh '''#!/usr/bin/env bash
                    set -euo pipefail
                    python3 -m venv .ci-venv
                    . .ci-venv/bin/activate
                    python -m pip install -r requirements-dev.txt
                    mkdir -p reports
                    python -m pytest -q --junitxml=reports/junit-tests.xml
                '''
            }
        }
        stage('Build hardened Docker image') {
            steps { sh 'docker build --pull -t "$IMAGE_TAG" .' }
        }
        stage('SECURITY GATE: SAST + SCA + Image + Secrets + IaC') {
            steps { sh 'bash ci/security_gate.sh' }
        }
        stage('Deploy kind (Kubernetes)') {
            when { expression { return params.RUN_K8S } }
            steps { sh 'bash ci/deploy_kind.sh' }
        }
        stage('DAST authenticated AFTER Kubernetes deployment') {
            when { expression { return params.RUN_K8S } }
            steps {
                withCredentials([usernamePassword(credentialsId: 'helpdesk-zap-user',
                                  usernameVariable: 'ZAP_USER', passwordVariable: 'ZAP_PASS')]) {
                    sh 'bash ci/dast_kind.sh'
                }
            }
        }
        stage('Admission validation') {
            when { expression { return params.RUN_K8S } }
            steps { sh 'bash ci/verify_admission.sh' }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'reports/**/*', allowEmptyArchive: true
            junit testResults: 'reports/junit*.xml', allowEmptyResults: true
        }
    }
}
