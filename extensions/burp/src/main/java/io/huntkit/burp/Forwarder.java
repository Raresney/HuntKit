package io.huntkit.burp;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Batches captures and posts them to the bridge on one background thread, so
 * Burp's proxy threads never wait on the network. When the queue is full new
 * captures are dropped and counted rather than blocking Burp.
 */
final class Forwarder {
    static final int QUEUE = 5000;
    static final int BATCH = 100;
    /** Bytes per POST, well under the bridge's 16 MB body limit. */
    static final long BATCH_BYTES = 8L * 1024 * 1024;

    private final BridgeClient client;
    private final Consumer<String> log;
    private final BlockingQueue<Capture> queue = new ArrayBlockingQueue<>(QUEUE);
    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "huntkit-bridge");
        t.setDaemon(true);
        return t;
    });

    final AtomicLong sent = new AtomicLong();
    final AtomicLong added = new AtomicLong();
    final AtomicLong dropped = new AtomicLong();
    final AtomicLong failed = new AtomicLong();
    final AtomicLong outOfScope = new AtomicLong();
    private volatile String lastError = "";

    Forwarder(BridgeClient client, Consumer<String> log) {
        this.client = client;
        this.log = log;
        worker.scheduleWithFixedDelay(this::flush, 2, 2, TimeUnit.SECONDS);
    }

    /** Queue a capture; never blocks the caller. */
    boolean offer(Capture c) {
        if (queue.offer(c)) {
            if (queue.size() >= BATCH) {
                worker.execute(this::flush);
            }
            return true;
        }
        dropped.incrementAndGet();
        return false;
    }

    /** Drain the queue in batches. Runs only on the worker thread. */
    void flush() {
        while (!queue.isEmpty()) {
            if (!client.configured()) {
                return;
            }
            List<Capture> batch = nextBatch();
            try {
                String summary = client.send(batch);
                sent.addAndGet(batch.size());
                long n = Json.intField(summary, "added");
                if (n > 0) {
                    added.addAndGet(n);
                }
                lastError = "";
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception e) {
                failed.addAndGet(batch.size());
                lastError = e.getMessage();
                log.accept("HuntKit bridge: " + e.getMessage());
                return;
            }
        }
    }

    /** Up to BATCH captures and BATCH_BYTES, always at least one. */
    private List<Capture> nextBatch() {
        List<Capture> batch = new ArrayList<>(BATCH);
        long bytes = 0;
        while (batch.size() < BATCH) {
            Capture next = queue.peek();
            if (next == null) {
                break;
            }
            long size = next.encodedSize();
            if (!batch.isEmpty() && bytes + size > BATCH_BYTES) {
                break;
            }
            batch.add(queue.poll());
            bytes += size;
        }
        return batch;
    }

    String lastError() {
        return lastError;
    }

    int pending() {
        return queue.size();
    }

    void shutdown() {
        worker.shutdownNow();
    }
}
