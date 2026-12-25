<!-- ABOUTME: What to know about a channel that posts to a Microsoft Teams workflow (docs/microsoft-teams.md). -->
<!-- ABOUTME: Microsoft answers before the workflow posts, so some failures never reach the delivery log. -->

<template>
  <section class="space-y-3" data-testid="teams-notes">
    <h2 class="text-lg font-medium">Microsoft Teams</h2>
    <ul class="list-disc space-y-2 pl-5 text-sm">
      <li>
        A delivery is shown as delivered once Microsoft has accepted it. If a message does not appear in Teams, look at
        the run history of the workflow: CVErt Ops cannot see a failure there.
      </li>
      <li>
        The workflow belongs to the person who made it and can stop when their account goes, so add a co-owner. Power
        Automate can also turn off a workflow that was not used for 90 days.
      </li>
      <li>
        A message holds at most 10 CVEs, and one is sent about every 50 seconds. An alert with many CVEs takes several
        minutes.
      </li>
    </ul>
  </section>
</template>
