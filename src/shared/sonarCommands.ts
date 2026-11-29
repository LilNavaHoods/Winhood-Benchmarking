export type SonarEcosystem = 'nodejs' | 'maven' | 'gradle' | 'dotnet' | 'cli';

export interface SonarScannerCommandEntry {
  install?: string;
  run: string;
  explanation: string;
}

export const SONAR_DOCKER_RUN_COMMAND =
  'docker run -d --name mqr-bridge -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 9000:9000 mqr-bridge:latest';

function stripTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return url.slice(0, end);
}

export function buildSonarScannerCommands(params: {
  projectKey?: string;
  hostUrl?: string;
  token?: string;
}): {
  cleanKey: string;
  cleanHost: string;
  cleanToken: string;
  commands: Record<SonarEcosystem, SonarScannerCommandEntry>;
} {
  const cleanKey = (params.projectKey || 'MEU_PROJETO').trim() || 'MEU_PROJETO';
  const cleanHost = stripTrailingSlashes((params.hostUrl || 'http://localhost:9000').trim() || 'http://localhost:9000');
  const cleanToken = (params.token || 'SEU_TOKEN').trim() || 'SEU_TOKEN';
  const commonFlags = `-Dsonar.projectKey=${cleanKey} -Dsonar.host.url=${cleanHost} -Dsonar.login=${cleanToken}`;

  const commands: Record<SonarEcosystem, SonarScannerCommandEntry> = {
    nodejs: {
      install: 'npm install -D mqr-bridge-scanner',
      run: `npx sonar-scanner ${commonFlags}`,
      explanation: 'Instala o pacote mqr-bridge-scanner e executa a varredura das pastas src/ via npx.',
    },
    maven: {
      run: `mvn clean verify sonar:sonar ${commonFlags}`,
      explanation: 'Compila o código Java, executa os testes unitários e aciona o sonar-maven-plugin.',
    },
    gradle: {
      run: `./gradlew sonar ${commonFlags}`,
      explanation: 'Executa a task oficial sonar no Gradle passando a URL do servidor e o token de acesso.',
    },
    dotnet: {
      install: 'dotnet tool install --global dotnet-sonarscanner',
      run: `dotnet-sonarscanner begin /k:"${cleanKey}" /d:sonar.host.url="${cleanHost}" /d:sonar.login="${cleanToken}" && dotnet build && dotnet-sonarscanner end /d:sonar.login="${cleanToken}"`,
      explanation: 'Inicia o coletor .NET, executa a compilação e finaliza o upload dos relatórios para o Sonar.',
    },
    cli: {
      run: `sonar-scanner ${commonFlags}`,
      explanation: 'Executa o binário global do SonarScanner CLI instalado na máquina ou no container.',
    },
  };

  return { cleanKey, cleanHost, cleanToken, commands };
}
