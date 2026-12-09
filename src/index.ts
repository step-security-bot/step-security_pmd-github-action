import * as core from '@actions/core'
import fs from 'fs'
import axios, { isAxiosError } from 'axios'
import * as artifact from '@actions/artifact'
import * as util from './util'
import * as sarif from './sarif'
import * as validator from './validator'
import * as annotations from './annotations'

const reportFormat = 'sarif'
const reportFile = 'pmd-report.sarif'

async function validateSubscription(): Promise<void> {
  const eventPath = process.env.GITHUB_EVENT_PATH
  let repoPrivate: boolean | undefined

  if (eventPath && fs.existsSync(eventPath)) {
    const eventData = JSON.parse(fs.readFileSync(eventPath, 'utf8'))
    repoPrivate = eventData?.repository?.private
  }

  const upstream = 'pmd/pmd-github-action'
  const action = process.env.GITHUB_ACTION_REPOSITORY
  const docsUrl =
    'https://docs.stepsecurity.io/actions/stepsecurity-maintained-actions'

  core.info('')
  core.info('\u001b[1;36mStepSecurity Maintained Action\u001b[0m')
  core.info(`Secure drop-in replacement for ${upstream}`)
  if (repoPrivate === false)
    core.info('\u001b[32m\u2713 Free for public repositories\u001b[0m')
  core.info(`\u001b[36mLearn more:\u001b[0m ${docsUrl}`)
  core.info('')

  if (repoPrivate === false) return

  const serverUrl = process.env.GITHUB_SERVER_URL || 'https://github.com'
  const body: Record<string, string> = { action: action || '' }
  if (serverUrl !== 'https://github.com') body.ghes_server = serverUrl
  try {
    await axios.post(
      `https://agent.api.stepsecurity.io/v1/github/${process.env.GITHUB_REPOSITORY}/actions/maintained-actions-subscription`,
      body,
      { timeout: 3000 }
    )
  } catch (error) {
    if (isAxiosError(error) && error.response?.status === 403) {
      core.error(
        `\u001b[1;31mThis action requires a StepSecurity subscription for private repositories.\u001b[0m`
      )
      core.error(
        `\u001b[31mLearn how to enable a subscription: ${docsUrl}\u001b[0m`
      )
      process.exit(1)
    }
    core.info('Timeout or API not reachable. Continuing to next step.')
  }
}

async function main(): Promise<void> {
  await validateSubscription()
  let pmdInfo
  let modifiedFiles
  let execOutput
  let violations
  const token = core.getInput('token', { required: false })
  const sourcePath = validator.validateSourcePath(
    core.getInput('sourcePath', { required: false })
  )
  try {
    pmdInfo = await util.downloadPmd(
      validator.validateVersion(core.getInput('version', { required: false })),
      token,
      validator.validateDownloadUrl(
        core.getInput('downloadUrl', { required: false })
      )
    )

    if (
      core.getInput('analyzeModifiedFilesOnly', { required: false }) === 'true'
    ) {
      core.info(`Determining modified files in ${sourcePath}...`)
      modifiedFiles = await util.determineModifiedFiles(token, sourcePath)
      if (modifiedFiles !== undefined && modifiedFiles.length === 0) {
        core.info(
          `No modified files have been found in ${sourcePath} - exiting`
        )
        core.setOutput('violations', 0)
        return
      }
    }

    execOutput = await util.executePmd(
      pmdInfo,
      modifiedFiles || sourcePath,
      validator.validateRulesets(core.getInput('rulesets', { required: true })),
      reportFormat,
      reportFile
    )

    core.info(`PMD exited with ${execOutput.exitCode}`)

    sarif.relativizeReport(reportFile)
    sarif.fixResults(reportFile)

    violations = sarif.countViolations(reportFile)
    core.setOutput('violations', violations)
    core.info(`PMD detected ${violations} violations.`)

    if (
      core.getInput('createGitHubAnnotations', { required: false }) === 'true'
    ) {
      const report = sarif.loadReport(reportFile)
      if (report) {
        annotations.processSarifReport(report)
      }
    }

    if (core.getInput('uploadSarifReport', { required: false }) === 'true') {
      const artifactName = 'PMD Report'
      const artifactClient = new artifact.DefaultArtifactClient()
      const { id, size } = await artifactClient.uploadArtifact(
        'PMD Report',
        [reportFile],
        '.'
      )
      core.info(
        `Created artifact ${artifactName} with id: ${id} (bytes: ${size})`
      )
    }
  } catch (error: unknown) {
    if (error instanceof Error) {
      core.setFailed(error.message)
    } else {
      core.setFailed(String(error))
    }
  }
}

main()
