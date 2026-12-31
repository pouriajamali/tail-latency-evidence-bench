namespace TailEvidence;

public sealed record FixedRateSample(long ArrivalUs, long? ServiceStartUs, long? CompletionUs, long? QueueUs,
    long? ServiceUs, long? EndToEndUs, long EndToEndLowerBoundUs);

public sealed record FixedRateP99(long? ValueUs, int Samples, int? Rank);

public sealed record FixedRateRun(int Offered, int Admitted, int CompletedAtCutoff, int WaitingAtCutoff,
    int InServiceAtCutoff, FixedRateP99 Queue, FixedRateP99 Service, FixedRateP99 EndToEnd,
    FixedRateP99 AllAdmittedEndToEndLowerBound, FixedRateSample[] Requests);

public sealed record FixedRateComparison(int Schema, string Clock, int PeriodUs, int ServiceUs, int CutoffUs,
    int PauseStartUs, int PauseEndUs, FixedRateRun Baseline, FixedRateRun ControlledPause);

public static class FixedRateExperiment
{
    private const int RequestCount = 101;
    private const int PeriodUs = 1_000;
    private const int ServiceUs = 1_000;
    private const int CutoffUs = 101_000;
    private const int PauseStartUs = 20_000;
    private const int PauseEndUs = 40_000;

    public static FixedRateComparison Compare() => new(1, "virtual-microseconds", PeriodUs, ServiceUs,
        CutoffUs, PauseStartUs, PauseEndUs, Run(false), Run(true));

    private static FixedRateRun Run(bool pause)
    {
        var requests = new FixedRateSample[RequestCount];
        long workerFree = 0;

        for (var index = 0; index < requests.Length; index++)
        {
            var arrival = (long)index * PeriodUs;
            var nextStart = Math.Max(arrival, workerFree);
            if (pause && nextStart >= PauseStartUs && nextStart < PauseEndUs)
                nextStart = PauseEndUs;

            // Starts exactly at cutoff are outside observation. Completions at cutoff count.
            long? start = nextStart < CutoffUs ? nextStart : null;
            workerFree = nextStart + ServiceUs;
            long? end = workerFree <= CutoffUs ? workerFree : null;
            requests[index] = new(arrival, start, end, start - arrival, end - start, end - arrival,
                (end ?? CutoffUs) - arrival);
        }

        var completed = requests.Where(request => request.CompletionUs.HasValue).ToArray();
        return new(RequestCount, RequestCount, completed.Length, requests.Count(request => request.ServiceStartUs is null),
            requests.Count(request => request.ServiceStartUs.HasValue && request.CompletionUs is null),
            P99(completed.Select(request => request.QueueUs!.Value).ToArray()),
            P99(completed.Select(request => request.ServiceUs!.Value).ToArray()),
            P99(completed.Select(request => request.EndToEndUs!.Value).ToArray()),
            P99(requests.Select(request => request.EndToEndLowerBoundUs).ToArray()), requests);
    }

    private static FixedRateP99 P99(long[] values) => new(Analyze.NearestRank(values, 99, 100),
        values.Length, values.Length == 0 ? null : (99 * values.Length + 99) / 100);
}
