<?php
// Match only the handset evidence for this job's audio receipts. A SIP
// NOTIFY to the same extension is a separate delivery.
$evidence = $delivery['phone_outcomes'] ?? [];
$contacts = [];
$missed = [
    'BUSY' => 'Busy · no answer', 'NOANSWER' => 'No answer',
    'CHANUNAVAIL' => 'Phone unavailable', 'CONGESTION' => 'Call congestion', 'CANCEL' => 'Call cancelled',
];
if (!empty($evidence['available']) && empty($evidence['truncated'])) {
    foreach ($evidence['targets'] ?? [] as $phone) {
        $contacts[$phone['recipient_id']][] = $phone;
    }
}
?>
<table>
<thead><tr><th>Channel</th><th>Destination</th><th>Result</th><th>Evidence</th></tr></thead>
<tbody>
<?php foreach ($delivery['receipts'] ?? [] as $receipt):
    $target = $receipt['target'] ?? '';
    $audio = ($receipt['channel'] ?? '') === 'audio' && ($receipt['state'] ?? '') === 'queued';
    $phones = $audio ? ($contacts[$target] ?? []) : [];
?>
<tr>
    <td><?php echo $e($receipt['channel'] ?? ''); ?></td>
    <td><?php echo $e($target); ?></td>
    <td>
        <?php echo $e($receipt['state'] ?? 'unknown'); ?>
        <?php if ($phones && !empty($receipt['detail'])): ?>
        <details><summary>Original receipt</summary><?php echo $e($receipt['detail']); ?></details>
        <?php endif; ?>
    </td>
    <td>
    <?php foreach ($phones as $phone):
        $status = $phone['dial_status'] ?? '';
        $answered = !empty($phone['answered']) || !empty($phone['joined']);
        $label = 'Phone outcome unconfirmed';
        $warning = false;
        if (empty($phone['uncertain'])) {
            if ($answered && in_array($status, ['', 'ANSWER'], true)) {
                $label = 'Answered · playback unverified';
            } elseif (!$answered && !empty($phone['ended']) && isset($missed[$status])) {
                $label = $missed[$status];
                $warning = true;
            }
        }
        if (count($phones) > 1) {
            $label = sprintf('Attempt %d, contact %d · %s', $phone['attempt'], $phone['contact_index'], $label);
        }
    ?>
        <div><strong<?php if ($warning): ?> class="text-danger"<?php endif; ?>><?php echo $e($label); ?></strong></div>
    <?php endforeach; ?>
    <?php if ($audio && !empty($evidence['truncated'])): ?><div>Phone evidence is incomplete.</div><?php endif; ?>
    <?php if (!$phones) { echo $e($receipt['detail'] ?? ''); } ?>
    </td>
</tr>
<?php endforeach; ?>
</tbody>
</table>
