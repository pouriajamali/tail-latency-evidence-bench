using TailEvidence;
using Xunit;

public class FixedRateExperimentTests
{
    [Fact]
    public void FixedArrivalsExposeQueueDelayWithoutChangingServiceTime()
    {
        var experiment = FixedRateExperiment.Compare();
        var baseline = experiment.Baseline;
        var paused = experiment.ControlledPause;
        var expectedArrivals = Enumerable.Range(0, 101).Select(index => index * 1_000L);
        Assert.Equal(expectedArrivals, baseline.Requests.Select(row => row.ArrivalUs));
        Assert.Equal(expectedArrivals, paused.Requests.Select(row => row.ArrivalUs));
        Assert.Equal(new FixedRateP99(0, 101, 100), baseline.Queue);
        Assert.Equal(new FixedRateP99(1_000, 101, 100), baseline.Service);
        Assert.Equal(new FixedRateP99(1_000, 101, 100), baseline.EndToEnd);

        // Run 20 requests before the pause, then 61 from 40 ms through cutoff.
        Assert.Equal(101, paused.Admitted);
        Assert.Equal(81, paused.CompletedAtCutoff);
        Assert.Equal(20, paused.WaitingAtCutoff);
        Assert.Equal(0, paused.InServiceAtCutoff);
        Assert.Equal(new FixedRateP99(20_000, 81, 81), paused.Queue);
        Assert.Equal(new FixedRateP99(1_000, 81, 81), paused.Service);
        Assert.Equal(new FixedRateP99(21_000, 81, 81), paused.EndToEnd);
        Assert.Equal(new FixedRateP99(21_000, 101, 100), paused.AllAdmittedEndToEndLowerBound);
    }

    [Fact]
    public void CutoffCountsACompletionAtItsBoundaryAndCensorsTheNextStart()
    {
        var paused = FixedRateExperiment.Compare().ControlledPause;
        Assert.Equal(new FixedRateSample(19_000, 19_000, 20_000, 0, 1_000, 1_000, 1_000), paused.Requests[19]);
        Assert.Equal(new FixedRateSample(20_000, 40_000, 41_000, 20_000, 1_000, 21_000, 21_000), paused.Requests[20]);
        Assert.Equal(new FixedRateSample(80_000, 100_000, 101_000, 20_000, 1_000, 21_000, 21_000), paused.Requests[80]);
        Assert.Equal(new FixedRateSample(81_000, null, null, null, null, null, 20_000), paused.Requests[81]);
        Assert.All(paused.Requests.Skip(81), row => Assert.Null(row.CompletionUs));
    }
}
